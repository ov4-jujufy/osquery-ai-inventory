#!/usr/bin/env python3
"""osquery AI inventory.

Uses osquery (osqueryi) to find local LLM runtimes, AI agents / agent hosts and
MCP servers (stdio and HTTP/SSE) on this machine, and prints a report.

Everything is read-only. No dependencies beyond Python 3.9+ and osquery.
"""
from __future__ import annotations

import argparse
import getpass
import glob
import http.client
import json
import os
import platform
import re
import shlex
import shutil
import socket
import sqlite3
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
KNOWN_AI_PORTS = {11434: "Ollama", 1234: "LM Studio", 1337: "Jan", 4891: "GPT4All", 12434: "Docker Model Runner"}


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
    ("Hermes Agent", lambda p: (p["name"] in ("Hermes", "hermes") and "helper" not in _lower(p))
        or re.search(r"hermes_cli|hermes-agent/venv", p["cmdline"])),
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
    ("Hermes Agent", ".hermes/config.yaml"),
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
    ("Hermes", ".hermes/models/%%"),
]
MIN_MODEL_BYTES = 100 * 1000 * 1000

APP_RE = re.compile(r"^(Claude|Cursor|Windsurf|Ollama|LM Studio|Jan|GPT4All|Msty|Visual Studio Code|Zed|"
                    r"ChatGPT|Docker|Goose|Kiro|Trae|Antigravity|Cherry Studio)\.app$")
NPM_RE = re.compile(r"^(@modelcontextprotocol/|@anthropic-ai/|@openai/|@google/gemini-cli|@langchain/|@ai-sdk/|"
                    r"mcp-|.*-mcp(-server)?$|ollama$|openai$|langchain$|@.+/mcp-)")
PY_RE = re.compile(r"^(mcp|fastmcp|ollama|openai|anthropic|langchain.*|langgraph.*|llama[-_]cpp[-_]python|"
                   r"llama[-_]index.*|vllm|mlx[-_]lm|autogen.*|crewai|smolagents|aider[-_]chat|litellm|pydantic[-_]ai.*)$", re.I)
DOCKER_RE = re.compile(r"(^|/)(mcp|ai)/|ollama|vllm|mcp|text-generation-inference|localai|open-webui|llama|litellm|langflow|"
                       r"flowise|dify|comfyui|anthropic|openai|huggingface|sglang|openhands|model-runner|whisper", re.I)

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


def _yaml_scalar(v: str):
    v = v.strip()
    if len(v) >= 2 and v[0] in "\"'" and v[-1] == v[0]:
        return v[1:-1]
    if v.lower() in ("true", "false"):
        return v.lower() == "true"
    return None if v.lower() in ("", "null", "~") else v


def parse_yaml_servers(text: str, key: str = "mcp_servers") -> dict:
    """Tiny indentation-based reader for one top-level `mcp_servers:` block (no PyYAML needed)."""
    lines = text.splitlines()
    start = next((i + 1 for i, ln in enumerate(lines) if re.match(rf"^{key}\s*:\s*(#.*)?$", ln)), None)
    if start is None:
        return {}
    servers, cur, name_indent, field_indent, sub = {}, None, None, None, None
    for ln in lines[start:]:
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        indent, body = len(ln) - len(ln.lstrip()), ln.strip()
        if indent == 0:
            break
        name_indent = indent if name_indent is None else name_indent
        if indent == name_indent:
            m = re.match(r"^([^:#]+):\s*(.*)$", body)
            if m:
                cur, field_indent, sub = m.group(1).strip().strip("'\""), None, None
                servers[cur] = {}
            continue
        if cur is None:
            continue
        field_indent = indent if field_indent is None else field_indent
        if indent == field_indent and not body.startswith("- "):
            m = re.match(r"^([\w.-]+):\s*(.*)$", body)
            if not m:
                continue
            k, v = m.group(1), re.split(r"\s+#", m.group(2))[0].strip()
            sub = k if v == "" else None
            if v.startswith("["):
                try:
                    servers[cur][k] = json.loads(v)
                except json.JSONDecodeError:
                    servers[cur][k] = [_yaml_scalar(x) for x in v.strip("[]").split(",") if x.strip()]
            elif v:
                servers[cur][k] = _yaml_scalar(v)
        elif sub:  # nested list item or mapping (args, env, headers)
            if body.startswith("- "):
                if not isinstance(servers[cur].get(sub), list):
                    servers[cur][sub] = []
                servers[cur][sub].append(_yaml_scalar(body[2:]))
            else:
                m = re.match(r"^([^:#]+):\s*(.*)$", body)
                if m:
                    if not isinstance(servers[cur].get(sub), dict):
                        servers[cur][sub] = {}
                    servers[cur][sub][m.group(1).strip()] = "***"  # values are never kept
    return servers


def load_config(path: str):
    text = Path(path).read_text(errors="replace")
    if path.endswith((".yaml", ".yml")):
        return {"mcp_servers": parse_yaml_servers(text)}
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
    if "goose" in path.lower():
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
    rows = osq.query("SELECT pid, parent, name, path, cmdline, uid, cwd FROM processes", "processes")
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
        if "helper" in p["name"].lower() or p["name"].lower() in SHELLS:
            continue  # a shell whose command line merely mentions a tool is not that tool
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


def listener_rows(procs, ports, roles, docker_ports=None):
    docker_ports = docker_ports or {}
    rows, seen = [], set()
    for pid, plist in ports.items():
        p = procs.get(pid)
        for r in plist:
            port = int(r["port"])
            role = docker_ports.get(port) or roles.get(pid) or KNOWN_AI_PORTS.get(port)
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


def npm_roots(homes: list[str]) -> list[str]:
    """Parent dirs of global node_modules folders (osquery's npm_packages `directory` is the parent)."""
    roots = ["/usr/local/lib", "/opt/homebrew/lib", "/usr/lib"]
    for h in homes:
        roots += glob.glob(f"{h}/.npm/_npx/*")  # npx cache: where `npx -y some-mcp-server` installs
        roots += [f"{h}/.npm-global/lib", f"{h}/.hermes/node/lib", f"{h}/.local/lib", f"{h}/.bun/install/global"]
        for pattern in (f"{h}/.nvm/versions/node/*/lib", f"{h}/.local/share/fnm/node-versions/*/installation/lib",
                        f"{h}/.local/share/pnpm/global/*", f"{h}/.volta/tools/image/node/*/lib"):
            roots += glob.glob(pattern)
    return [r for r in dict.fromkeys(roots) if os.path.isdir(os.path.join(r, "node_modules"))]


def py_env(path: str) -> str:
    m = re.search(r"/uv/tools/([^/]+)/", path)
    if m:
        return f"uv tool: {m.group(1)}"
    m = re.search(r"/([^/]+)/(?:lib|Lib)(?:64)?/python[\d.]+/site-packages", path)
    if m and m.group(1) not in ("Versions", "usr", "local"):
        return f"venv: {m.group(1)}"
    if "/nix/store/" in path:
        return "nix"
    return "system / user"


def nix_name_version(store_path: str) -> tuple[str, str]:
    base = re.sub(r"^/nix/store/[a-z0-9]{32}-", "", store_path)
    m = re.match(r"^(.*?)-(\d[\w.+-]*)$", base)
    return (m.group(1), m.group(2)) if m else (base, "")


def parse_nix_manifest(path: str) -> list[dict]:
    text = read_head(path, 5_000_000)
    rows = []
    if path.endswith(".json"):
        try:
            els = json.loads(text).get("elements", {})
        except (json.JSONDecodeError, AttributeError):
            return []
        items = els.items() if isinstance(els, dict) else enumerate(els)
        for key, e in items:
            for sp in (e.get("storePaths") or [e.get("outPath", "")]):
                if not sp:
                    continue
                name, ver = nix_name_version(sp)
                if isinstance(key, str) and key and not key.isdigit():
                    name = key if not ver else name  # profile entry name beats store-path guess when version unknown
                rows.append({"name": name, "version": ver, "path": sp})
    else:  # nix-env manifest.nix
        for m in re.finditer(r'name = "([^"]+)";', text):
            name, ver = nix_name_version("/nix/store/" + "0" * 32 + "-" + m.group(1))
            rows.append({"name": name, "version": ver, "path": path})
    return rows


def find_nix_packages(osq: "Osquery", homes: list[str], everything: bool) -> list[dict]:
    cands = []
    for h in homes:
        cands += [f"{h}/.nix-profile/manifest.json", f"{h}/.nix-profile/manifest.nix",
                  f"{h}/.local/state/nix/profiles/profile/manifest.json"]
    cands += ["/nix/var/nix/profiles/default/manifest.json", "/nix/var/nix/profiles/default/manifest.nix"]
    cands += glob.glob("/nix/var/nix/profiles/per-user/*/profile/manifest.json")
    paths = ", ".join(sql_quote(c) for c in dict.fromkeys(cands))
    present = {r["path"] for r in osq.query(f"SELECT path FROM file WHERE path IN ({paths})", "nix manifests")}
    rows, seen = [], set()
    for path in dict.fromkeys(cands):
        if path in present:
            for r in parse_nix_manifest(path):
                if (r["name"], r["version"]) not in seen:
                    seen.add((r["name"], r["version"]))
                    rows.append(dict(r, profile=path))
    if everything and shutil.which("nix-store"):  # full closure (dependencies too) needs the nix CLI
        for h in homes:
            profile = f"{h}/.nix-profile"
            if os.path.exists(profile):
                try:
                    out = subprocess.run(["nix-store", "-q", "--requisites", profile], capture_output=True, text=True, timeout=120).stdout
                except (OSError, subprocess.TimeoutExpired):
                    continue
                for sp in out.split():
                    name, ver = nix_name_version(sp)
                    if sp.endswith(".drv") or (name, ver) in seen:
                        continue
                    seen.add((name, ver))
                    rows.append({"name": name, "version": ver, "path": sp, "profile": profile})
    return sorted(rows, key=lambda r: r["name"].lower())


def installed_software(osq: Osquery, homes: list[str], everything: bool = False):
    """Returns apps, npm, python, nix. AI/MCP-related only unless `everything`."""
    apps, npm, py = [], [], []
    if platform.system() == "Darwin":
        for r in osq.query("SELECT name, bundle_version, path FROM apps", "apps"):
            if everything or APP_RE.match(r["name"]):
                apps.append({"name": r["name"], "version": r["bundle_version"], "path": r["path"]})
    seen = set()
    for root in npm_roots(homes):
        for r in osq.query(f"SELECT name, version, path FROM npm_packages WHERE directory = {sql_quote(root)}", "npm_packages"):
            top_level = r["path"].count("/node_modules/") == 1  # skip nested dependencies of dependencies
            if top_level and (everything or NPM_RE.match(r["name"])) and (r["name"], r["path"]) not in seen:
                seen.add((r["name"], r["path"]))
                npm.append({"name": r["name"], "version": r["version"],
                            "scope": "npx cache" if "/_npx/" in r["path"] else "global", "path": r["path"]})
    seen = set()
    for r in osq.query("SELECT name, version, path FROM python_packages", "python_packages"):
        if (everything or PY_RE.match(r["name"])) and (r["name"], r["path"]) not in seen:
            seen.add((r["name"], r["path"]))
            py.append({"name": r["name"], "version": r["version"], "env": py_env(r["path"]), "path": r["path"]})
    nix = find_nix_packages(osq, homes, everything)
    if not everything:
        nix = [r for r in nix if NPM_RE.match(r["name"]) or PY_RE.match(r["name"]) or re.search(
            r"ollama|llama|vllm|mcp|aider|claude|codex|gemini|whisper|open-webui|lmstudio", r["name"], re.I)]
    return apps, sorted(npm, key=lambda r: r["name"]), sorted(py, key=lambda r: r["name"].lower()), nix

# ----------------------------------------------------------------------------
# Behavioral heuristics: find custom-built MCP servers / LLM clients / agents
# ----------------------------------------------------------------------------

AI_DOMAINS = [
    "api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "api.mistral.ai", "api.groq.com",
    "api.together.xyz", "api.cohere.com", "api.cohere.ai", "openrouter.ai", "api.x.ai", "api.deepseek.com",
    "api.perplexity.ai", "router.huggingface.co", "api-inference.huggingface.co", "api.fireworks.ai",
    "api.replicate.com", "api.cerebras.ai", "integrate.api.nvidia.com",
]
ENV_RE = re.compile(r"^(ANTHROPIC|OPENAI|AZURE_OPENAI|GEMINI|GOOGLE_API|GOOGLE_GENAI|MISTRAL|GROQ|TOGETHER|COHERE|OPENROUTER|"
                    r"XAI|DEEPSEEK|PERPLEXITY|HF|HUGGINGFACE|HUGGING_FACE|REPLICATE|FIREWORKS|OLLAMA|LLM|MCP)(_|$)")
MCP_SRC_RE = re.compile(r"FastMCP\(|from mcp\.server|import mcp\.server|mcp\.server\.|StdioServerTransport|"
                        r"StreamableHTTPServerTransport|SSEServerTransport|@modelcontextprotocol/sdk|McpServer\(|mcp\.run\(|"
                        r"mcp-go|rmcp::|\"method\"\s*:\s*\"tools/list\"|tools/call")
LLM_SRC_RE = re.compile(r"(import|from)\s+(anthropic|openai|ollama|litellm|google\.generativeai|google\.genai|langchain\w*|llama_index)\b|"
                        r"@anthropic-ai/sdk|from ['\"]openai['\"]|require\(['\"]openai['\"]\)|messages\.create\(|"
                        r"chat\.completions|api\.anthropic\.com|api\.openai\.com|localhost:11434|/v1/chat/completions")
_DEP_MCP = r"mcp|fastmcp|@modelcontextprotocol/sdk"
_DEP_LLM = (r"anthropic|openai|ollama|litellm|langchain[\w-]*|llama[-_]index[\w-]*|google-genai|google-generativeai|"
            r"pydantic[-_]ai[\w-]*|crewai|autogen[\w-]*|vllm|llama[-_]cpp[-_]python|@anthropic-ai/sdk|@ai-sdk/[\w-]+")
DEP_MCP_RE = re.compile(rf"(?m)(^|[\"'\s])({_DEP_MCP})([\"']?\s*([:=<>~!\[,;]|$))")
DEP_LLM_RE = re.compile(rf"(?m)(^|[\"'\s])({_DEP_LLM})([\"']?\s*([:=<>~!\[,;]|$))")
MANIFESTS = ("requirements.txt", "pyproject.toml", "package.json", "uv.lock", "Pipfile", "go.mod", "Cargo.toml")
SCRIPT_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx")
_TEXT_CACHE: dict = {}


def read_head(path: str, limit: int = 200_000) -> str:
    if path not in _TEXT_CACHE:
        try:
            with open(path, "rb") as fh:
                _TEXT_CACHE[path] = fh.read(limit).decode("utf-8", "replace")
        except OSError:
            _TEXT_CACHE[path] = ""
    return _TEXT_CACHE[path]


def script_of(p: dict):
    try:
        toks = shlex.split(p["cmdline"])
    except ValueError:
        toks = p["cmdline"].split()
    for t in toks[1:]:
        if t.endswith(SCRIPT_EXT):
            f = t if os.path.isabs(t) else os.path.join(p.get("cwd") or "", t)
            if os.path.isfile(f):
                return f
    return None


def is_interpreter(p: dict) -> bool:
    n = p["name"].lower()
    return n in INTERPRETERS or n.startswith(("python", "node"))


def resolve_ai_ips() -> dict:
    ips = {}
    for d in AI_DOMAINS:
        try:
            for info in socket.getaddrinfo(d, 443, type=socket.SOCK_STREAM):
                ips[info[4][0]] = d
        except OSError:
            continue
    return ips


def find_heuristics(osq: "Osquery", procs: dict, known: set, llm_ports: set, use_dns: bool) -> list[dict]:
    sig = defaultdict(list)  # pid -> [(strength, role, text)]

    # 1. source + dependency fingerprints for interpreter processes (catches custom MCP servers / agents)
    for pid, p in procs.items():
        if not is_interpreter(p):
            continue
        script = script_of(p)
        if script:
            text = read_head(script)
            if MCP_SRC_RE.search(text):
                sig[pid].append(("strong", "mcp", f"source: MCP server code ({os.path.basename(script)})"))
            if LLM_SRC_RE.search(text):
                sig[pid].append(("strong", "llm", f"source: LLM SDK/API use ({os.path.basename(script)})"))
        cwd = p.get("cwd") or ""
        if cwd and cwd not in ("/", str(Path.home())):
            for m in MANIFESTS:
                text = read_head(os.path.join(cwd, m))
                if not text:
                    continue
                found = {x.group(2) for x in DEP_MCP_RE.finditer(text)}
                if found:
                    sig[pid].append(("strong", "mcp", f"deps ({m}): {','.join(sorted(found))}"))
                found = {x.group(2) for x in DEP_LLM_RE.finditer(text)}
                if found:
                    sig[pid].append(("strong", "llm", f"deps ({m}): {','.join(sorted(found)[:3])}"))

    # 2. who talks to a local LLM server or to a hosted LLM API
    ips = resolve_ai_ips() if use_dns else {}
    for r in osq.query("SELECT pid, remote_address, remote_port FROM process_open_sockets WHERE remote_port != 0", "process_open_sockets"):
        pid, addr, port = int(r["pid"]), r["remote_address"], int(r["remote_port"])
        if addr in ("127.0.0.1", "::1") and port in llm_ports:
            sig[pid].append(("strong", "llm", f"connects to local LLM port :{port}"))
        elif port == 443 and addr in ips:
            sig[pid].append(("strong", "llm", f"connects to {ips[addr]}"))

    # 3. env var NAMES only (values are never selected)
    envs = defaultdict(set)
    for r in osq.query("SELECT pid, key FROM process_envs WHERE key LIKE '%API_KEY' OR key LIKE 'OLLAMA_%' OR key LIKE 'OPENAI_%' "
                       "OR key LIKE 'ANTHROPIC_%' OR key LIKE 'MCP_%' OR key LIKE 'LLM_%' OR key LIKE 'GEMINI_%' OR key LIKE 'HF_%'",
                       "process_envs"):
        if ENV_RE.match(r["key"]):
            envs[int(r["pid"])].add(r["key"])
    for pid, keys in envs.items():
        sig[pid].append(("weak", "llm", "env: " + ",".join(sorted(keys)[:3])))

    rows = []
    for pid, items in sig.items():
        p = procs.get(pid)
        if not p or pid in known or "helper" in p["name"].lower() or p["name"].lower() in SHELLS:
            continue
        strong = {text.split(":")[0].split(" (")[0] for st_, _, text in items if st_ == "strong"}
        if not strong and not is_interpreter(p):
            continue  # env vars alone on a compiled binary are too noisy
        role = "MCP server (custom)" if any(r == "mcp" for _, r, _ in items) else "LLM client / agent (custom)"
        conf = "high" if len(strong) >= 2 else "medium" if strong else "low"
        rows.append({"confidence": conf, "role": role, "pid": pid, "name": p["name"],
                     "signals": "; ".join(dict.fromkeys(t for _, _, t in items)),
                     "command": redact_text(p["cmdline"] or p["path"])})
    order = {"high": 0, "medium": 1, "low": 2}
    rows.sort(key=lambda r: (order[r["confidence"]], r["role"], r["pid"]))
    return rows


# ----------------------------------------------------------------------------
# Active probe (opt-in): ask local listeners whether they speak MCP / an LLM API
# ----------------------------------------------------------------------------

_INIT = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "ai-inventory-probe", "version": __version__}}})


def _http(host, port, method, path, body=None, headers=None, timeout=1.5):
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read1(4096).decode("utf-8", "replace")
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def probe_port(host: str, port: int) -> list[dict]:
    found = []
    for path in ("/mcp", "/", "/api/mcp", "/mcp/"):
        r = _http(host, port, "POST", path, _INIT, {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
        if r is None:
            return found  # nothing speaking HTTP here
        if '"jsonrpc"' in r[1]:
            name = re.search(r'"serverInfo"\s*:\s*\{[^}]*?"name"\s*:\s*"([^"]+)"', r[1])
            kind = "MCP server (streamable HTTP)" if "serverInfo" in r[1] else "JSON-RPC endpoint (MCP-like, verify)"
            found.append({"endpoint": path, "type": kind, "detail": name.group(1) if name else ""})
            break
    r = _http(host, port, "GET", "/sse", None, {"Accept": "text/event-stream"})
    if r and "event: endpoint" in r[1]:
        found.append({"endpoint": "/sse", "type": "MCP server (legacy SSE)", "detail": ""})
    r = _http(host, port, "GET", "/api/tags")
    if r and r[0] == 200 and '"models"' in r[1]:
        found.append({"endpoint": "/api/tags", "type": "Ollama API", "detail": ""})
    for path in ("/v1/models", "/engines/v1/models"):  # second one is Docker Model Runner
        r = _http(host, port, "GET", path)
        if r and r[0] == 200 and '"data"' in r[1] and '"object"' in r[1]:
            found.append({"endpoint": path, "type": "OpenAI-compatible LLM API", "detail": ""})
            break
    return found


def run_probes(procs: dict, ports: dict, candidates: set, everything: bool, extra_ports: set = frozenset()) -> list[dict]:
    me = os.geteuid() if hasattr(os, "geteuid") else -1
    seen, rows = set(), []
    for pid, plist in ports.items():
        p = procs.get(pid)
        if not p:
            continue
        if me != 0 and str(p["uid"]) != str(me):
            continue  # only probe listeners owned by the current user
        docker_owned = p["name"].startswith("com.docker")
        if not (everything or pid in candidates or is_interpreter(p) or docker_owned):
            continue
        for r in plist:
            addr, port = r["address"], int(r["port"])
            if str(r["protocol"]) != "6" or port in seen or (docker_owned and not everything and port not in extra_ports):
                continue
            host = "::1" if addr == "::1" else "127.0.0.1" if addr in ("0.0.0.0", "::", "*", "") or addr.startswith("127.") else None
            if not host:
                continue
            seen.add(port)
            for f in probe_port(host, port):
                rows.append(dict(f, port=port, pid=pid, process=p["name"], bind=bind_scope(addr)))
    return sorted(rows, key=lambda r: r["port"])


# ----------------------------------------------------------------------------
# Docker / Docker Desktop (containers run in a VM, so host process tables can't see them)
# ----------------------------------------------------------------------------

def _env_keys(text: str) -> list[str]:
    return sorted(set(re.findall(r'(?:^|[\[",\s])([A-Za-z_][A-Za-z0-9_]*)=', text or "")))  # names only; values dropped


def find_docker(osq: "Osquery", everything: bool):
    sockets = ["/var/run/docker.sock"] + glob.glob("/Users/*/.docker/run/docker.sock") + glob.glob("/home/*/.docker/desktop/docker.sock")
    if not any(os.path.exists(x) for x in sockets):
        return [], [], {}
    ports = defaultdict(list)
    for r in osq.query("SELECT id, type, port, host_ip, host_port FROM docker_container_ports", "docker_container_ports"):
        ports[r["id"]].append(r)
    containers, port_map = [], {}
    for r in osq.query("SELECT id, name, image, command, state, status, env_variables FROM docker_containers", "docker_containers"):
        why = []
        if DOCKER_RE.search(r["image"]):
            why.append(f"image: {r['image'].split('@')[0]}")
        if re.search(r"\bmcp\b|mcp[-_]|fastmcp|modelcontextprotocol", r["command"] or "", re.I):
            why.append("command mentions MCP")
        for key in _env_keys(r.get("env_variables", "")):
            if ENV_RE.match(key):
                why.append(f"env: {key}")
                break
        plist = []
        for pr in ports.get(r["id"], []):
            host = pr["host_port"]
            if str(host) not in ("", "0"):
                plist.append(f"{pr['host_ip'] or '*'}:{host}->{pr['port']}/{pr['type']}")
                if int(host) in KNOWN_AI_PORTS or int(pr["port"]) in KNOWN_AI_PORTS:
                    why.append(f"AI port {pr['port']}")
        if why or everything:
            row = {"name": r["name"].lstrip("/"), "image": r["image"].split("@")[0], "state": r["state"], "ports": ", ".join(plist),
                   "why": "; ".join(dict.fromkeys(why)), "host_ports": [int(pr["host_port"]) for pr in ports.get(r["id"], [])
                                                                       if str(pr["host_port"]) not in ("", "0") and pr["type"] == "tcp"]}
            containers.append(row)
            for hp in row["host_ports"]:
                port_map[hp] = f"Docker: {row['name']} ({row['image']})"
    images = []
    for r in osq.query("SELECT id, tags FROM docker_images", "docker_images"):
        if everything or DOCKER_RE.search(r["tags"] or ""):
            images.append({"tags": r["tags"], "size": human_size(int(r.get("size_bytes") or 0)) if r.get("size_bytes") else "",
                           "id": r["id"][:12]})
    return containers, images, port_map


def find_docker_desktop(osq: "Osquery", homes: list[str]):
    """Docker Desktop features that live in files: MCP Toolkit profiles and Model Runner models."""
    rows, models, notes = [], [], []
    want = {}
    for h in homes:
        want[f"{h}/.docker/mcp/mcp-toolkit.db"] = "db"
        want[f"{h}/.docker/mcp/registry.yaml"] = "registry"
        want[f"{h}/.docker/models/models.json"] = "models"
    paths = ", ".join(sql_quote(x) for x in want)
    for r in osq.query(f"SELECT path FROM file WHERE path IN ({paths})", "docker desktop files"):
        kind = want.get(r["path"])
        if kind == "db":
            try:  # read-only; the `secrets` column is never selected
                con = sqlite3.connect(f"file:{r['path']}?mode=ro", uri=True, timeout=2)
                for pid_, pname, servers in con.execute("SELECT id, name, servers FROM working_set"):
                    for sv in json.loads(servers or "[]"):
                        snap = (sv.get("snapshot") or {}).get("server") or {}
                        image = (sv.get("image") or snap.get("image") or "").split("@")[0]
                        remote = sv.get("endpoint") or (snap.get("remote") or {}).get("url") or ""
                        rows.append({"client": f"Docker MCP Toolkit ({pname})", "server": snap.get("name") or image or "?",
                                     "transport": "http/sse" if remote else "docker (stdio)",
                                     "target": sanitize_url(remote) if remote else image, "env_keys": "", "disabled": "",
                                     "scope": "", "file": r["path"]})
                con.close()
            except (sqlite3.Error, ValueError) as exc:
                notes.append(f"{r['path']}: could not read MCP Toolkit profiles ({exc.__class__.__name__})")
        elif kind == "registry":
            for name, cfg in parse_yaml_servers(read_head(r["path"]), "registry").items():
                rows.append({"client": "Docker MCP Toolkit (registry)", "server": name, "transport": "docker (stdio)",
                             "target": str((cfg or {}).get("ref") or "catalog image"), "env_keys": "", "disabled": "",
                             "scope": "", "file": r["path"]})
        elif kind == "models":
            try:
                for m in json.loads(read_head(r["path"])).get("models", []):
                    for tag in m.get("tags") or [m.get("id", "?")[:19]]:
                        models.append({"source": "Docker Model Runner", "model": tag.replace("docker.io/", ""), "size": "",
                                       "path": r["path"]})
            except json.JSONDecodeError:
                notes.append(f"{r['path']}: could not parse")
    return rows, models, notes


def run_scan(osq: Osquery, deep: bool = False, probe: bool = False, probe_all: bool = False, use_dns: bool = True,
             all_packages: bool = False) -> dict:
    homes = home_dirs(osq)
    procs, ports = scan_processes(osq)
    runtimes, agents, mcp_running = classify(procs, ports)
    docker, docker_images, docker_ports = find_docker(osq, all_packages)
    toolkit_rows, dd_models, dd_notes = find_docker_desktop(osq, homes)
    known = set(runtimes) | set(agents) | {q for m in mcp_running if m["evidence"] == "cmdline" for q in m["pids"]}
    llm_ports = set(KNOWN_AI_PORTS) | {int(x["port"]) for pid in runtimes for x in ports.get(pid, [])}
    heur = find_heuristics(osq, procs, known, llm_ports, use_dns)
    # Refine "child of an agent host" candidates with what the heuristics learned about them
    by_pid = {h["pid"]: h for h in heur}
    refined = []
    for m in mcp_running:
        if m["evidence"] != "cmdline":
            hit = [by_pid[q] for q in m["pids"] if q in by_pid]
            if any(h["role"].startswith("MCP") for h in hit):
                m["evidence"] = "child of host + MCP source/deps"
                heur = [h for h in heur if h["pid"] not in m["pids"]]
            elif hit:
                continue  # an LLM client / agent, not an MCP server: reported under heuristics
            else:
                m["evidence"] = "child of host (unverified)"
        refined.append(m)
    mcp_running = refined
    probes = run_probes(procs, ports, known | {h["pid"] for h in heur}, probe_all, set(docker_ports) | set(KNOWN_AI_PORTS)) \
        if (probe or probe_all) else []
    for pr_ in probes:  # tie confirmed endpoints back to the container that publishes them
        for c in docker:
            if pr_["port"] in c["host_ports"]:
                c["why"] = "; ".join(filter(None, [c["why"], f"probe: {pr_['type']}"]))

    roles = {pid: lbl for pid, lbl in runtimes.items()}
    roles.update({pid: f"{lbl} (agent)" for pid, lbl in agents.items()})
    roles.update({m["pid"]: "MCP server" for m in mcp_running})
    roles.update({h["pid"]: h["role"] for h in heur})
    for pid, plist in ports.items():  # docker-published ports are owned by Docker Desktop's backend, not the container
        if procs.get(pid, {}).get("name", "").startswith(("com.docker", "vpnkit", "docker")) and any(int(x["port"]) in docker_ports for x in plist):
            roles.setdefault(pid, "Docker published port")

    runtime_rows = []
    for pid, label in runtimes.items():
        listening = sorted({f"{bind_scope(x['address'])}:{x['port']}" for x in ports.get(pid, [])})
        runtime_rows.append({"runtime": label, "pid": pid, "name": procs[pid]["name"], "listen": ", ".join(listening),
                             "command": redact_text(procs[pid]["cmdline"] or procs[pid]["path"])})
    seen_rt = {r["pid"] for r in runtime_rows}
    for pid, plist in ports.items():  # runtimes that only show up by port (e.g. Docker Model Runner, Ollama in Docker)
        for x in plist:
            label = KNOWN_AI_PORTS.get(int(x["port"]))
            if label and pid not in runtimes and (pid, x["port"]) not in seen_rt:
                seen_rt.add((pid, x["port"]))
                pr = procs.get(pid, {})
                runtime_rows.append({"runtime": f"{label} (by port)", "pid": pid, "name": pr.get("name", "?"),
                                     "listen": f"{bind_scope(x['address'])}:{x['port']}", "command": redact_text(pr.get("cmdline", ""))})
    agent_rows = []
    for pid, label in agents.items():
        agent_rows.append({"agent": label, "pid": pid, "name": procs[pid]["name"],
                           "command": redact_text(procs[pid]["cmdline"] or procs[pid]["path"])})

    configured, errors = [], list(dd_notes)
    for client, path in find_config_files(osq, homes, deep):
        rows, err = parse_config_file(client, path)
        configured += rows
        if err:
            errors.append(err)
    configured += toolkit_rows
    apps, npm, py, nix = installed_software(osq, homes, all_packages)

    return {
        "host": {"hostname": platform.node(), "os": f"{platform.system()} {platform.release()}", "user": getpass.getuser(),
                 "osquery": osq.version(), "time": time.strftime("%Y-%m-%d %H:%M:%S"), "root": os.geteuid() == 0 if hasattr(os, "geteuid") else False},
        "runtimes": sorted(runtime_rows, key=lambda r: (r["runtime"], r["pid"])),
        "models": find_models(osq, homes) + dd_models,
        "agents": sorted(agent_rows, key=lambda r: (r["agent"], r["pid"])),
        "mcp_running": mcp_running,
        "heuristics": heur,
        "probes": probes,
        "probe_ran": bool(probe or probe_all),
        "mcp_configured": sorted(configured, key=lambda r: (r["client"], r["server"])),
        "listeners": listener_rows(procs, ports, roles, docker_ports),
        "apps": apps, "npm": npm, "python": py, "nix": nix, "docker": docker, "docker_images": docker_images, "all_packages": all_packages,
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
    out.append(f"  Packages (npm/pip/nix)     : {len(result['npm'])} / {len(result['python'])} / {len(result['nix'])}"
               + ("" if result["all_packages"] else "  (AI-related only)"))
    out.append(f"  Custom / unrecognized      : {len(result['heuristics'])}  (behavioral heuristics)")
    if result["probe_ran"]:
        out.append(f"  Endpoints confirmed (probe): {len(result['probes'])}")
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
    section("Custom / unrecognized AI processes (behavioral heuristics)", result["heuristics"],
            [("confidence", "CONF", 6), ("role", "LIKELY ROLE", 28), ("pid", "PID", 7), ("name", "PROCESS", 14),
             ("signals", "SIGNALS", 70), ("command", "COMMAND", 120)],
            "(no name matching: source code, dependencies, connections, env var names)")
    if result["probe_ran"]:
        section("Probe results (confirmed endpoints)", result["probes"],
                [("port", "PORT", 6), ("bind", "BIND", 15), ("type", "TYPE", 36), ("endpoint", "PATH", 12),
                 ("detail", "SERVER NAME", 20), ("pid", "PID", 7), ("process", "PROCESS", 16)],
                "(sent an MCP `initialize` / GET /v1/models to your own loopback listeners)")
    section("MCP servers (configured)", result["mcp_configured"],
            [("client", "CLIENT", 18), ("server", "SERVER", 24), ("transport", "TRANSPORT", 10), ("disabled", "OFF", 3),
             ("env_keys", "ENV KEYS", 24), ("target", "COMMAND / URL", 120)],
            "(secrets are redacted; env values are never shown)")
    section("AI-related listening ports", result["listeners"],
            [("port", "PORT", 6), ("bind", "BIND", 15), ("role", "ROLE", 26), ("pid", "PID", 7), ("process", "PROCESS", 16),
             ("command", "COMMAND", 120)])
    scope = "all" if result["all_packages"] else "AI / MCP only; use --all-packages for everything"
    section("Installed apps" if result["all_packages"] else "Installed AI apps", result["apps"], [("name", "APP", 28), ("version", "VERSION", 14), ("path", "PATH", 120)])
    section(f"npm packages ({scope})", result["npm"], [("name", "PACKAGE", 40), ("version", "VERSION", 14), ("scope", "SCOPE", 10), ("path", "PATH", 120)])
    section(f"Python packages / pip ({scope})", result["python"],
            [("name", "PACKAGE", 30), ("version", "VERSION", 14), ("env", "ENVIRONMENT", 24), ("path", "PATH", 120)])
    section(f"Nix packages ({scope})", result["nix"], [("name", "PACKAGE", 34), ("version", "VERSION", 14), ("path", "STORE PATH", 120)],
            "(profile manifests; with --all-packages also the full closure when `nix-store` exists)")
    section("Docker containers, running" + ("" if result["all_packages"] else " (AI / MCP related)"), result["docker"],
            [("name", "NAME", 26), ("image", "IMAGE", 38), ("state", "STATE", 9), ("ports", "PUBLISHED PORTS", 34), ("why", "WHY", 70)],
            "(containers live in Docker's VM; read through the Docker socket)")
    section("Docker images" + ("" if result["all_packages"] else " (AI / MCP related)"), result["docker_images"],
            [("tags", "TAGS", 60), ("id", "ID", 12), ("size", "SIZE", 10)])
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
    ap.add_argument("--probe", action="store_true",
                    help="actively probe your own loopback listeners (interpreter-owned or already suspected) for MCP / LLM APIs")
    ap.add_argument("--probe-all", action="store_true", help="like --probe, but probe every TCP listener owned by you")
    ap.add_argument("--no-dns", action="store_true", help="do not resolve LLM API hostnames (disables the API-egress signal)")
    ap.add_argument("--all-packages", action="store_true",
                    help="list every npm / pip / nix package (and every app, container) instead of only AI / MCP related ones")
    ap.add_argument("--osqueryi", help="path to osqueryi if it is not on PATH")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)

    binary = find_osqueryi(args.osqueryi)
    if not binary:
        print("error: osqueryi not found. Install osquery (https://osquery.io/downloads) or pass --osqueryi PATH.",
              file=sys.stderr)
        return 2

    result = run_scan(Osquery(binary), deep=args.deep, probe=args.probe, probe_all=args.probe_all, use_dns=not args.no_dns, all_packages=args.all_packages)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        color = sys.stdout.isatty() and not args.no_color and "NO_COLOR" not in os.environ
        print(render(result, Style(color), shutil.get_terminal_size((140, 24)).columns))
    return 0


if __name__ == "__main__":
    sys.exit(main())
