#!/usr/bin/env python3
"""osquery AI inventory.

Uses osquery (osqueryi) to find local LLM runtimes, AI agents / agent hosts and
MCP servers (stdio and HTTP/SSE) on this machine, and prints a report.

Everything is read-only. No dependencies beyond Python 3.9+ and osquery.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from collections import defaultdict, deque
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

try:  # Python 3.11+
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None

__version__ = "0.1.0"

OSQUERY_CANDIDATES = [
    "osqueryi",
    "/usr/local/bin/osqueryi",
    "/opt/homebrew/bin/osqueryi",
    "/opt/osquery/bin/osqueryi",
    "/usr/bin/osqueryi",
    "/Applications/osquery.app/Contents/MacOS/osqueryi",
]

# ----------------------------------------------------------------------------
# Signatures
# ----------------------------------------------------------------------------

# Interpreters / launchers that commonly front a stdio MCP server.
INTERPRETERS = {
    "node", "npx", "npm", "pnpm", "yarn", "bun", "bunx", "deno", "tsx",
    "python", "python3", "uv", "uvx", "pipx", "docker", "podman", "ruby", "java",
}
SHELLS = {"bash", "zsh", "sh", "fish", "dash"}

MCP_RE = re.compile(r"modelcontextprotocol|fastmcp|\bmcp\b|mcp_|_mcp", re.I)
BRIDGE_RE = re.compile(r"mcp-remote|mcp-proxy|mcp_proxy|supergateway", re.I)
HTTP_HINT_RE = re.compile(r"--transport[= ](http|sse|streamable)|--sse|--http|streamable-http", re.I)

# Ports that are a strong signal on their own.
KNOWN_AI_PORTS = {11434: "Ollama", 1234: "LM Studio", 1337: "Jan", 4891: "GPT4All"}


def _lower(p):
    return p["path"].lower()


RUNTIME_RULES = [
    ("Ollama", lambda p: p["name"].lower() == "ollama" or re.search(r"ollama\.app/|/ollama (serve|runner)", p["hay"])),
    ("LM Studio", lambda p: re.search(r"lm studio\.app/|\.lmstudio/|lm-studio", p["hay"])),
    ("llama.cpp", lambda p: p["name"].lower() in {"llama-server", "llama-cli", "llama-cpp", "llamafile"}
        or re.search(r"llama_cpp\.server|llama-server", p["hay"])),
    ("vLLM", lambda p: re.search(r"\bvllm\b", p["hay"])),
    ("MLX LM", lambda p: re.search(r"mlx_lm|mlx-lm", p["hay"])),
    ("Jan", lambda p: re.search(r"/jan\.app/", p["hay"])),
    ("GPT4All", lambda p: re.search(r"gpt4all", p["hay"])),
    ("LocalAI", lambda p: p["name"].lower() == "local-ai"),
    ("Other (TGI / Kobold / Open WebUI)", lambda p: re.search(
        r"text-generation-(launcher|inference|webui)|koboldcpp|open-webui|open_webui", p["hay"])),
]

AGENT_RULES = [
    ("Claude Code", lambda p: p["name"] == "claude" or re.search(r"@anthropic-ai/claude-code|claude-code/(cli|dist)", p["hay"])),
    ("Claude Desktop", lambda p: p["name"] == "Claude" and "helper" not in _lower(p)
        or _lower(p).endswith("claude.app/contents/macos/claude") or p["name"].lower() == "claude-desktop"),
    ("Cursor", lambda p: p["name"] == "Cursor" or _lower(p).endswith("cursor.app/contents/macos/cursor")),
    ("Windsurf", lambda p: p["name"].lower() == "windsurf"
        or _lower(p).endswith(("windsurf.app/contents/macos/windsurf", "windsurf.app/contents/macos/electron"))),
    ("VS Code (MCP host)", lambda p: _lower(p).endswith("visual studio code.app/contents/macos/electron")
        or (p["name"] == "code" and p["path"].startswith("/usr"))),
    ("Codex CLI", lambda p: p["name"] == "codex" or "@openai/codex" in p["hay"]),
    ("Gemini CLI", lambda p: p["name"] == "gemini" or "@google/gemini-cli" in p["hay"]),
    ("Aider", lambda p: p["name"] == "aider" or re.search(r"(^|[/\s])aider(\s|$)", p["cmdline"])),
    ("Goose", lambda p: p["name"].lower() == "goose"),
    ("OpenCode", lambda p: p["name"].lower() == "opencode" or "opencode-ai" in p["hay"]),
    ("Agent framework (python)", lambda p: p["name"].lower().startswith("python") and re.search(
        r"langgraph|crewai|autogen|smolagents|pydantic_ai|llama_index|langchain", p["cmdline"])),
]

# (client label, path relative to a home directory)
CONFIG_FILES = [
    ("Claude Desktop", "Library/Application Support/Claude/claude_desktop_config.json"),
    ("Claude Desktop", ".config/Claude/claude_desktop_config.json"),
    ("Claude Code", ".claude.json"),
    ("Cursor", ".cursor/mcp.json"),
    ("Windsurf", ".codeium/windsurf/mcp_config.json"),
    ("VS Code", "Library/Application Support/Code/User/mcp.json"),
    ("VS Code", ".config/Code/User/mcp.json"),
    ("Codex CLI", ".codex/config.toml"),
    ("Gemini CLI", ".gemini/settings.json"),
    ("Zed", ".config/zed/settings.json"),
    ("Cline", "Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"),
    ("Goose", ".config/goose/config.yaml"),
]
PROJECT_CONFIGS = [("Project (.mcp.json)", ".mcp.json"), ("Project (Cursor)", ".cursor/mcp.json"),
                   ("Project (VS Code)", ".vscode/mcp.json")]

MODEL_LOCATIONS = [
    ("LM Studio", ".lmstudio/models/%%"),
    ("LM Studio", ".cache/lm-studio/models/%%"),
    ("Hugging Face cache", ".cache/huggingface/hub/%/blobs/%"),
    ("GPT4All", "Library/Application Support/nomic.ai/GPT4All/%"),
    ("GPT4All", ".local/share/nomic.ai/GPT4All/%"),
    ("Jan", "Library/Application Support/Jan/data/models/%%"),
    ("Jan", "jan/models/%%"),
]
MIN_MODEL_BYTES = 100 * 1000 * 1000

APP_RE = re.compile(r"^(Claude|Cursor|Windsurf|Ollama|LM Studio|Jan|GPT4All|Msty|Visual Studio Code|Zed|"
                    r"ChatGPT|Goose|Kiro|Trae|Antigravity|Cherry Studio)\.app$")
NPM_RE = re.compile(r"^(@modelcontextprotocol/|@anthropic-ai/|@openai/|@google/gemini-cli|@langchain/|@ai-sdk/|"
                    r"mcp-|.*-mcp(-server)?$|ollama$|openai$|langchain$|@.+/mcp-)")
PY_RE = re.compile(r"^(mcp|fastmcp|ollama|openai|anthropic|langchain.*|langgraph.*|llama[-_]cpp[-_]python|"
                   r"llama[-_]index.*|vllm|mlx[-_]lm|autogen.*|crewai|smolagents|aider[-_]chat|litellm|pydantic[-_]ai.*)$", re.I)
DOCKER_RE = re.compile(r"ollama|vllm|mcp|text-generation-inference|localai|open-webui|llama", re.I)

# ----------------------------------------------------------------------------
# Redaction helpers (never print secrets that appear in args / URLs)
# ----------------------------------------------------------------------------

_SECRET_WORD = r"(token|secret|key|password|passwd|auth|bearer|credential)"
_FLAG_VALUE_RE = re.compile(r"(?i)(--?[\w-]*" + _SECRET_WORD + r"[\w-]*(?:=|\s+))(\S+)")
_TOKEN_RE = re.compile(r"\b(sk-[A-Za-z0-9_-]{10,}|ghp_\w{20,}|github_pat_\w{20,}|xox[abprs]-[\w-]{10,}|AKIA\w{12,})\b")
_BEARER_RE = re.compile(r"(?i)(bearer\s+)\S+")


def redact_text(s: str) -> str:
    s = _FLAG_VALUE_RE.sub(lambda m: m.group(1) + "***", s)
    s = _BEARER_RE.sub(lambda m: m.group(1) + "***", s)
    s = re.sub(r"(https?://[^\s?#]+)\?\S+", r"\1?***", s)
    return _TOKEN_RE.sub("***", s)


def sanitize_url(url: str) -> str:
    try:
        u = urlsplit(url)
        host = u.hostname or ""
        if u.port:
            host += f":{u.port}"
        return urlunsplit((u.scheme, host, u.path, "", ""))  # drops userinfo, query, fragment
    except ValueError:
        return "<invalid url>"


# ----------------------------------------------------------------------------
# osquery wrapper
# ----------------------------------------------------------------------------

def sql_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def find_osqueryi(explicit: str | None) -> str | None:
    for cand in ([explicit] if explicit else OSQUERY_CANDIDATES):
        found = shutil.which(cand) if cand else None
        if found:
            return found
    return None


class Osquery:
    def __init__(self, binary: str):
        self.binary = binary
        self.warnings: list[str] = []

    def version(self) -> str:
        try:
            out = subprocess.run([self.binary, "--version"], capture_output=True, text=True, timeout=30).stdout
            return out.strip().replace("osqueryi version ", "")
        except Exception:  # noqa: BLE001
            return "unknown"

    def query(self, sql: str, label: str = "") -> list[dict]:
        try:
            p = subprocess.run([self.binary, "--json", sql], capture_output=True, text=True, timeout=180)
        except subprocess.TimeoutExpired:
            self.warnings.append(f"{label or sql[:50]}: timed out")
            return []
        if p.returncode != 0:
            msg = (p.stderr.strip() or p.stdout.strip() or f"exit {p.returncode}").splitlines()[0]
            self.warnings.append(f"{label or sql[:50]}: {msg}")
            return []
        text = p.stdout.strip()
        if not text:
            return []
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            self.warnings.append(f"{label or sql[:50]}: could not parse osquery output")
            return []


# ----------------------------------------------------------------------------
# Config parsing
# ----------------------------------------------------------------------------

SERVER_KEYS = ("mcpServers", "servers", "mcp_servers", "context_servers")


def _strip_jsonc(text: str) -> str:
    text = re.sub(r"(?m)^\s*//.*$", "", text)
    return re.sub(r",(\s*[}\]])", r"\1", text)


def load_config(path: str):
    text = Path(path).read_text(errors="replace")
    if path.endswith(".toml"):
        return tomllib.loads(text) if tomllib else None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(_strip_jsonc(text))


def iter_server_maps(data):
    """Yield (scope, {name: server_cfg}) pairs found in a parsed config."""
    if not isinstance(data, dict):
        return
    for key in SERVER_KEYS:
        value = data.get(key)
        if isinstance(value, dict) and value:
            yield "", value
    projects = data.get("projects")  # ~/.claude.json keeps per-project servers here
    if isinstance(projects, dict):
        for proj, pdata in projects.items():
            if isinstance(pdata, dict) and isinstance(pdata.get("mcpServers"), dict) and pdata["mcpServers"]:
                yield proj, pdata["mcpServers"]


def describe_server(name: str, cfg) -> dict:
    cfg = cfg if isinstance(cfg, dict) else {}
    url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl")
    typ = str(cfg.get("type") or cfg.get("transport") or "").lower()
    if url or typ in {"http", "sse", "streamable-http", "streamable_http"}:
        transport = "http/sse" if not typ or typ == "http" else typ
        target = sanitize_url(str(url)) if url else "(no url)"
    else:
        transport = "stdio"
        args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
        target = redact_text(" ".join([str(cfg.get("command", ""))] + [str(a) for a in args])).strip() or "(no command)"
        if BRIDGE_RE.search(target):
            transport = "stdio->remote"
    env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
    disabled = cfg.get("disabled") is True or cfg.get("enabled") is False
    return {
        "server": name,
        "transport": transport,
        "target": target,
        "env_keys": ",".join(sorted(env)) if env else "",
        "disabled": "yes" if disabled else "",
    }


def parse_config_file(client: str, path: str) -> tuple[list[dict], str | None]:
    if path.endswith((".yaml", ".yml")):
        return [{"client": client, "server": "(yaml - not parsed)", "transport": "?", "target": "",
                 "env_keys": "", "disabled": "", "scope": "", "file": path}], None
    try:
        data = load_config(path)
    except Exception as exc:  # noqa: BLE001
        return [], f"{path}: could not parse ({exc.__class__.__name__})"
    if data is None:
        return [], f"{path}: TOML needs Python 3.11+ to parse"
    rows = []
    for scope, servers in iter_server_maps(data):
        for name, cfg in servers.items():
            row = describe_server(name, cfg)
            row.update(client=client, scope=scope, file=path)
            rows.append(row)
    return rows, None


# ----------------------------------------------------------------------------
# Detection
# ----------------------------------------------------------------------------

def bind_scope(addr: str) -> str:
    if addr.startswith("127.") or addr == "::1":
        return "loopback"
    if addr in ("0.0.0.0", "::", "*", ""):
        return "ALL INTERFACES"
    return addr


def home_dirs(osq: Osquery) -> list[str]:
    rows = osq.query(
        "SELECT directory FROM users WHERE shell NOT LIKE '%nologin%' AND shell NOT LIKE '%/false' "
        "AND shell != '' AND directory NOT IN ('/var/empty','/nonexistent','/dev/null','/')", "users")
    homes = sorted({r["directory"] for r in rows if os.path.isdir(r["directory"])})
    return homes or [str(Path.home())]


def match_first(rules, proc):
    for label, pred in rules:
        try:
            if pred(proc):
                return label
        except Exception:  # noqa: BLE001
            continue
    return None


def scan_processes(osq: Osquery):
    rows = osq.query("SELECT pid, parent, name, path, cmdline, uid FROM processes", "processes")
    me = os.getpid()
    procs = {}
    for r in rows:
        pid = int(r["pid"])
        if pid == me or r["name"].lower().startswith("osquery"):
            continue
        r["pid"], r["parent"] = pid, int(r["parent"])
        r["hay"] = f"{r['path']} {r['cmdline']}".lower()
        procs[pid] = r
    ports = defaultdict(list)
    for r in osq.query("SELECT pid, port, address, protocol FROM listening_ports WHERE port != 0", "listening_ports"):
        ports[int(r["pid"])].append(r)
    return procs, ports


def classify(procs, ports):
    runtimes, agents = {}, {}
    for pid, p in procs.items():
        if "helper" in p["name"].lower():
            continue
        label = match_first(RUNTIME_RULES, p)
        if label:
            runtimes[pid] = label
            continue
        label = match_first(AGENT_RULES, p)
        if label:
            agents[pid] = label

    children = defaultdict(list)
    for pid, p in procs.items():
        children[p["parent"]].append(pid)

    # nearest agent-host ancestor, found by walking down from every agent
    host_of = {}
    for apid, label in agents.items():
        queue = deque(children[apid])
        while queue:
            cur = queue.popleft()
            if cur in host_of or cur in agents:
                continue
            host_of[cur] = label
            queue.extend(children[cur])

    mcp = []
    for pid, p in procs.items():
        if pid in runtimes or pid in agents:
            continue
        name = p["name"].lower()
        if "helper" in name or name in SHELLS:
            continue
        by_cmd = bool(MCP_RE.search(p["cmdline"]))
        host = host_of.get(pid)
        child_candidate = bool(host) and name in INTERPRETERS
        if not (by_cmd or child_candidate):
            continue
        listening = ports.get(pid, [])
        if listening:
            kind = "HTTP/SSE server (listening)"
        elif BRIDGE_RE.search(p["cmdline"]):
            kind = "stdio -> remote bridge"
        elif HTTP_HINT_RE.search(p["cmdline"]):
            kind = "HTTP/SSE (flag), not listening yet"
        elif host:
            kind = "stdio (child of host)"
        else:
            kind = "unknown (standalone)"
        mcp.append({
            "kind": kind,
            "pid": pid,
            "host": host or "",
            "evidence": "cmdline" if by_cmd else "child of agent host",
            "listen": ", ".join(sorted({f"{bind_scope(x['address'])}:{x['port']}" for x in listening})),
            "command": redact_text(p["cmdline"] or p["path"]),
        })
    # npx/npm/disclaimer wrappers: keep only the leaf process of each wrapper chain
    matched = {m["pid"] for m in mcp}
    parents = {procs[pid]["parent"] for pid in matched}
    mcp = [m for m in mcp if m["pid"] not in parents]
    # identical servers started several times are shown once with a count
    grouped = {}
    for m in mcp:
        key = (m["kind"], m["host"], m["listen"], m["command"])
        if key in grouped:
            grouped[key]["count"] += 1
            grouped[key]["pids"].append(m["pid"])
        else:
            grouped[key] = dict(m, count=1, pids=[m["pid"]])
    mcp = list(grouped.values())
    for m in mcp:
        m["pid"] = m["pids"][0]
    mcp.sort(key=lambda r: (r["kind"], r["pid"]))
    return runtimes, agents, mcp


def listener_rows(procs, ports, roles):
    rows, seen = [], set()
    for pid, plist in ports.items():
        p = procs.get(pid)
        for r in plist:
            port = int(r["port"])
            role = roles.get(pid) or KNOWN_AI_PORTS.get(port)
            if not role:
                continue
            key = (pid, port, r["address"])
            if key in seen:
                continue
            seen.add(key)
            rows.append({
                "port": port, "bind": bind_scope(r["address"]), "role": role, "pid": pid,
                "process": p["name"] if p else "?", "command": redact_text((p or {}).get("cmdline", "")),
            })
    rows.sort(key=lambda r: r["port"])
    return rows


def find_config_files(osq: Osquery, homes: list[str], deep: bool):
    wanted = {}
    for home in homes:
        for client, rel in CONFIG_FILES:
            wanted[f"{home}/{rel}"] = client
    paths = ", ".join(sql_quote(p) for p in wanted)
    found = [(wanted[r["path"]], r["path"]) for r in osq.query(f"SELECT path FROM file WHERE path IN ({paths})", "config files")
             if r["path"] in wanted]
    if deep:
        for home in homes:
            for depth in (1, 2, 3):
                for client, rel in PROJECT_CONFIGS:
                    pattern = home + "/" + "/".join(["%"] * depth) + "/" + rel
                    for r in osq.query(f"SELECT path FROM file WHERE path LIKE {sql_quote(pattern)}", "project configs"):
                        found.append((client, r["path"]))
    return found


def find_models(osq: Osquery, homes: list[str]):
    models, big = [], []
    for home in homes + ["/usr/share/ollama"]:
        base = f"{home}/.ollama/models"
        for r in osq.query(f"SELECT path FROM file WHERE path LIKE {sql_quote(base + '/manifests/%%')} AND type = 'regular'", "ollama manifests"):
            parts = r["path"].split("/manifests/", 1)[-1].split("/")
            if len(parts) >= 3:
                ns = "" if parts[-3] == "library" else parts[-3] + "/"
                models.append({"source": "Ollama", "model": f"{ns}{parts[-2]}:{parts[-1]}", "size": "", "path": base})
    for home in homes:
        for label, rel in MODEL_LOCATIONS:
            sql = (f"SELECT path, size FROM file WHERE path LIKE {sql_quote(home + '/' + rel)} "
                   f"AND type = 'regular' AND size > {MIN_MODEL_BYTES}")
            for r in osq.query(sql, f"model files ({label})"):
                model = os.path.basename(r["path"])
                hf = re.search(r"/models--([^/]+)--([^/]+)/blobs/", r["path"])
                if hf:
                    model = f"{hf.group(1)}/{hf.group(2)} (blob)"
                big.append({"source": label, "model": model, "size": human_size(int(r["size"])), "path": r["path"]})
        sql = (f"SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS total FROM file WHERE "
               f"path LIKE {sql_quote(home + '/.ollama/models/blobs/%')} AND type = 'regular'")
        for r in osq.query(sql, "ollama blobs"):
            if int(r["n"]):
                big.append({"source": "Ollama", "model": f"{r['n']} blob files", "size": human_size(int(r["total"])),
                            "path": f"{home}/.ollama/models/blobs"})
    return models + big


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1000 or unit == "TB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1000
    return str(n)


def installed_software(osq: Osquery, homes: list[str]):
    apps, npm, py, docker = [], [], [], []
    if platform.system() == "Darwin":
        for r in osq.query("SELECT name, bundle_version, path FROM apps", "apps"):
            if APP_RE.match(r["name"]):
                apps.append({"name": r["name"], "version": r["bundle_version"], "path": r["path"]})
    npm_dirs = ["/usr/local/lib/node_modules", "/opt/homebrew/lib/node_modules", "/usr/lib/node_modules"]
    npm_dirs += [f"{h}/.npm-global/lib/node_modules" for h in homes]
    seen = set()
    for d in npm_dirs:
        if not os.path.isdir(d):
            continue
        for r in osq.query(f"SELECT name, version, path FROM npm_packages WHERE directory = {sql_quote(d)}", "npm_packages"):
            if NPM_RE.match(r["name"]) and (r["name"], r["path"]) not in seen:
                seen.add((r["name"], r["path"]))
                npm.append({"name": r["name"], "version": r["version"], "path": r["path"]})
    seen = set()
    for r in osq.query("SELECT name, version, path FROM python_packages", "python_packages"):
        if PY_RE.match(r["name"]) and (r["name"], r["path"]) not in seen:
            seen.add((r["name"], r["path"]))
            py.append({"name": r["name"], "version": r["version"], "path": r["path"]})
    for r in osq.query("SELECT name, image, state, ports FROM docker_containers", "docker_containers"):
        if DOCKER_RE.search(r["image"]) or DOCKER_RE.search(r["name"]):
            docker.append({"name": r["name"], "image": r["image"], "state": r["state"], "ports": r["ports"]})
    osq.warnings[:] = [w for w in osq.warnings if not w.startswith("docker_containers")]  # docker simply not running
    return apps, sorted(npm, key=lambda r: r["name"]), sorted(py, key=lambda r: r["name"]), docker


def run_scan(osq: Osquery, deep: bool = False) -> dict:
    homes = home_dirs(osq)
    procs, ports = scan_processes(osq)
    runtimes, agents, mcp_running = classify(procs, ports)

    roles = {pid: lbl for pid, lbl in runtimes.items()}
    roles.update({pid: f"{lbl} (agent)" for pid, lbl in agents.items()})
    roles.update({m["pid"]: "MCP server" for m in mcp_running})

    runtime_rows = []
    for pid, label in runtimes.items():
        listening = sorted({f"{bind_scope(x['address'])}:{x['port']}" for x in ports.get(pid, [])})
        runtime_rows.append({"runtime": label, "pid": pid, "name": procs[pid]["name"], "listen": ", ".join(listening),
                             "command": redact_text(procs[pid]["cmdline"] or procs[pid]["path"])})
    agent_rows = []
    for pid, label in agents.items():
        agent_rows.append({"agent": label, "pid": pid, "name": procs[pid]["name"],
                           "command": redact_text(procs[pid]["cmdline"] or procs[pid]["path"])})

    configured, errors = [], []
    for client, path in find_config_files(osq, homes, deep):
        rows, err = parse_config_file(client, path)
        configured += rows
        if err:
            errors.append(err)
    apps, npm, py, docker = installed_software(osq, homes)

    return {
        "host": {"hostname": platform.node(), "os": f"{platform.system()} {platform.release()}", "user": getpass.getuser(),
                 "osquery": osq.version(), "time": time.strftime("%Y-%m-%d %H:%M:%S"), "root": os.geteuid() == 0 if hasattr(os, "geteuid") else False},
        "runtimes": sorted(runtime_rows, key=lambda r: (r["runtime"], r["pid"])),
        "models": find_models(osq, homes),
        "agents": sorted(agent_rows, key=lambda r: (r["agent"], r["pid"])),
        "mcp_running": mcp_running,
        "mcp_configured": sorted(configured, key=lambda r: (r["client"], r["server"])),
        "listeners": listener_rows(procs, ports, roles),
        "apps": apps, "npm": npm, "python": py, "docker": docker,
        "warnings": osq.warnings + errors,
    }


# ----------------------------------------------------------------------------
# Rendering
# ----------------------------------------------------------------------------

class Style:
    def __init__(self, enabled: bool):
        self.on = enabled

    def _w(self, code, s):
        return f"\033[{code}m{s}\033[0m" if self.on else s

    def bold(self, s): return self._w("1", s)
    def dim(self, s): return self._w("2", s)
    def red(self, s): return self._w("31;1", s)
    def green(self, s): return self._w("32", s)
    def cyan(self, s): return self._w("36;1", s)


_HOME_RE = re.compile(r"(?<![\w.])(/Users/[^/\s]+|/home/[^/\s]+)")


def clip(s, width):
    s = _HOME_RE.sub("~", str(s)).replace("\n", " ")
    return s if len(s) <= width else s[: max(width - 1, 1)] + "…"


def render_table(rows, cols, term_width, st: Style) -> str:
    if not rows:
        return st.dim("  (none found)")
    widths = [min(mx, max(len(h), max(len(str(r.get(k, ""))) for r in rows))) for k, h, mx in cols]
    used = sum(widths[:-1]) + 2 * len(cols) + 2
    widths[-1] = max(18, min(widths[-1], term_width - used))
    lines = ["  " + "  ".join(clip(h, w).ljust(w) for (_, h, _), w in zip(cols, widths))]
    lines[0] = st.bold(lines[0])
    lines.append(st.dim("  " + "  ".join("─" * w for w in widths)))
    for r in rows:
        line = "  " + "  ".join(clip(r.get(k, ""), w).ljust(w) for (k, _, _), w in zip(cols, widths))
        lines.append(line.replace("ALL INTERFACES", st.red("ALL INTERFACES")))
    return "\n".join(lines)


def render(result: dict, st: Style, term_width: int) -> str:
    out = []
    h = result["host"]
    out.append(st.cyan("osquery AI inventory") + st.dim(f"  v{__version__}"))
    out.append(st.dim(f"{h['hostname']} · {h['os']} · user {h['user']} · osquery {h['osquery']} · {h['time']}"))
    if not h["root"]:
        out.append(st.dim("Not running as root: osquery may hide other users' process command lines. Try sudo for a full view."))
    out.append("")
    stdio = sum(1 for m in result["mcp_running"] if m["kind"].startswith("stdio"))
    http = sum(1 for m in result["mcp_running"] if m["kind"].startswith("HTTP"))
    out.append(st.bold("Summary"))
    out.append(f"  Local LLM runtimes running : {len({r['runtime'] for r in result['runtimes']})}")
    out.append(f"  Models found on disk       : {len(result['models'])}")
    out.append(f"  Agents / agent hosts       : {len(result['agents'])}")
    out.append(f"  MCP servers running        : {len(result['mcp_running'])}  (stdio: {stdio}, HTTP/SSE: {http})")
    out.append(f"  MCP servers configured     : {len(result['mcp_configured'])}")
    exposed = [x for x in result["listeners"] if x["bind"] == "ALL INTERFACES"]
    out.append(f"  AI listeners               : {len(result['listeners'])}  ({len(exposed)} on all interfaces)")

    def section(title, rows, cols, note=""):
        out.append("")
        out.append(st.cyan(title) + (st.dim("  " + note) if note else ""))
        out.append(render_table(rows, cols, term_width, st))

    section("Local LLM runtimes (running)", result["runtimes"],
            [("runtime", "RUNTIME", 22), ("pid", "PID", 7), ("listen", "LISTENING", 28), ("command", "COMMAND", 120)])
    section("Models on disk", result["models"],
            [("source", "SOURCE", 20), ("model", "MODEL / FILE", 40), ("size", "SIZE", 10), ("path", "PATH", 120)],
            "(files > 100 MB in known model folders, plus Ollama manifests)")
    section("Agents and agent hosts (running)", result["agents"],
            [("agent", "AGENT", 26), ("pid", "PID", 7), ("name", "PROCESS", 20), ("command", "COMMAND", 120)])
    section("MCP servers (running)", result["mcp_running"],
            [("kind", "TRANSPORT", 34), ("pid", "PID", 7), ("count", "#", 3), ("host", "AGENT HOST", 18), ("listen", "LISTENING", 26),
             ("evidence", "EVIDENCE", 20), ("command", "COMMAND", 120)],
            "(stdio servers have no port: detected by command line / parent process)")
    section("MCP servers (configured)", result["mcp_configured"],
            [("client", "CLIENT", 18), ("server", "SERVER", 24), ("transport", "TRANSPORT", 10), ("disabled", "OFF", 3),
             ("env_keys", "ENV KEYS", 24), ("target", "COMMAND / URL", 120)],
            "(secrets are redacted; env values are never shown)")
    section("AI-related listening ports", result["listeners"],
            [("port", "PORT", 6), ("bind", "BIND", 15), ("role", "ROLE", 26), ("pid", "PID", 7), ("process", "PROCESS", 16),
             ("command", "COMMAND", 120)])
    section("Installed AI apps", result["apps"], [("name", "APP", 28), ("version", "VERSION", 14), ("path", "PATH", 120)])
    section("npm packages (AI / MCP)", result["npm"], [("name", "PACKAGE", 40), ("version", "VERSION", 14), ("path", "PATH", 120)])
    section("Python packages (AI / MCP)", result["python"], [("name", "PACKAGE", 30), ("version", "VERSION", 14), ("path", "PATH", 120)])
    section("Docker containers (AI / MCP)", result["docker"],
            [("name", "NAME", 28), ("image", "IMAGE", 40), ("state", "STATE", 10), ("ports", "PORTS", 60)])
    if result["warnings"]:
        out.append("")
        out.append(st.bold("Notes / warnings"))
        out.extend(st.dim("  - " + clip(w, term_width - 6)) for w in result["warnings"])
    return "\n".join(out)


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Detect local LLMs, AI agents and MCP servers using osquery.")
    ap.add_argument("--json", action="store_true", help="print machine-readable JSON instead of tables")
    ap.add_argument("--deep", action="store_true",
                    help="also look for project-level .mcp.json / .cursor / .vscode configs up to 3 folders below each home dir (slower)")
    ap.add_argument("--osqueryi", help="path to osqueryi if it is not on PATH")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)

    binary = find_osqueryi(args.osqueryi)
    if not binary:
        print("error: osqueryi not found. Install osquery (https://osquery.io/downloads) or pass --osqueryi PATH.",
              file=sys.stderr)
        return 2

    result = run_scan(Osquery(binary), deep=args.deep)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        color = sys.stdout.isatty() and not args.no_color and "NO_COLOR" not in os.environ
        print(render(result, Style(color), shutil.get_terminal_size((140, 24)).columns))
    return 0


if __name__ == "__main__":
    sys.exit(main())
