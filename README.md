# osquery-ai-inventory

A single-file Python script that uses [osquery](https://osquery.io) to find the AI software running on a machine:

- **Local LLM runtimes**: Ollama, LM Studio, llama.cpp, vLLM, MLX LM, Jan, GPT4All, LocalAI and others, including the ports they listen on and the models on disk
- **Agents and agent hosts**: Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Hermes Agent, Codex CLI, Gemini CLI, Aider, Goose, OpenCode and Python agent frameworks
- **MCP servers**
  - **Running**: HTTP/SSE servers (a process with a listening port) and stdio servers (a child process of an agent host)
  - **Configured**: servers declared in client config files, parsed into name, transport and command/URL
- **Docker / Docker Desktop**: running AI/MCP containers (with published ports), AI images, the Docker Model Runner API and its models, and MCP Toolkit servers
- **Installed software**: apps, npm packages (global and `npx` cache), pip / uv / venv Python packages, Nix profile packages, and Docker containers. By default only AI/MCP-related ones are shown, and `--all-packages` lists everything.

It is read-only, has no Python dependencies, and prints a table report or JSON.

## Requirements

| Requirement | Notes |
|---|---|
| Python **3.9+** | Standard library only. TOML configs (Codex CLI) need Python 3.11+ to be parsed. |
| osquery (`osqueryi`) | Any recent 5.x release. |
| macOS or Linux | Windows is untested. |

## Installation

### 1. Install osquery

**macOS**

```bash
brew install --cask osquery
```

or download the `.pkg` from <https://osquery.io/downloads>.

**Debian / Ubuntu**

```bash
sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://pkg.osquery.io/deb/pubkey.gpg | sudo tee /etc/apt/keyrings/osquery.asc >/dev/null
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/osquery.asc] https://pkg.osquery.io/deb deb main" \
  | sudo tee /etc/apt/sources.list.d/osquery.list
sudo apt-get update && sudo apt-get install osquery
```

**RHEL / Fedora**

```bash
curl -L https://pkg.osquery.io/rpm/GPG | sudo tee /etc/pki/rpm-gpg/RPM-GPG-KEY-osquery
sudo yum-config-manager --add-repo https://pkg.osquery.io/rpm/osquery-s3-rpm.repo
sudo yum-config-manager --enable osquery-s3-rpm-repo
sudo yum install osquery
```

Check it works:

```bash
osqueryi --version
```

### 2. Get the script

```bash
git clone <this-repo-url> osquery-ai-inventory
cd osquery-ai-inventory
```

There is nothing else to install, so there is no `pip install` step.

## Usage

```bash
python3 ai_inventory.py                # table report
sudo python3 ai_inventory.py           # recommended: see every user's processes
python3 ai_inventory.py --json > inventory.json
python3 ai_inventory.py --deep         # also search ~/*/.mcp.json, .cursor/mcp.json, .vscode/mcp.json (3 levels deep)
python3 ai_inventory.py --probe        # also ask your own local listeners "are you MCP / an LLM API?"
python3 ai_inventory.py --probe-all    # probe every TCP listener you own, not just suspects
python3 ai_inventory.py --no-dns       # skip resolving LLM API hostnames
python3 ai_inventory.py --all-packages # list EVERY npm / pip / nix package (and app, container), not just AI-related ones
python3 ai_inventory.py --osqueryi /path/to/osqueryi
python3 ai_inventory.py --no-color
```

`osqueryi` is found on `PATH` or in the usual install locations (`/usr/local/bin`, `/opt/homebrew/bin`, `/opt/osquery/bin`, `/Applications/osquery.app/...`).

A scan takes roughly 10 seconds, most of it osquery startup per query.

### Reading the output

| Section | What it means |
|---|---|
| Local LLM runtimes | A matching process, plus its listening address. `ALL INTERFACES` (shown in red) means the API is reachable from the network, not just localhost. |
| Models on disk | Ollama manifests, plus model files over 100 MB in the LM Studio, Hugging Face, GPT4All, Jan and Hermes folders. |
| Agents and agent hosts | Running agent apps and CLIs. Electron helper processes are ignored. |
| MCP servers (running) | `HTTP/SSE server (listening)` is a process with a port. `stdio (child of host)` is a process spawned by an agent host or matching MCP naming. `stdio -> remote bridge` is `mcp-remote`, `mcp-proxy` or similar, which talks stdio locally and HTTP to a remote server. `#` is how many identical instances are running. |
| MCP servers (configured) | Parsed from client config files: Claude Desktop, Claude Code (`~/.claude.json`, including per-project servers), Cursor, Windsurf, VS Code, Hermes Agent (`~/.hermes/config.yaml`, `mcp_servers` block), Codex CLI, Gemini CLI, Zed, Cline and Goose (listed only, its YAML is not parsed). |
| AI-related listening ports | Listeners owned by anything classified above, plus the well-known ports 11434, 1234, 1337 and 4891. |

## Custom-built MCP servers, LLMs and agents

Name matching only finds tools the script already knows. For anything custom, the "Custom / unrecognized" section looks at behavior instead of names. A process is flagged by these signals, strongest first:

| Signal | Example | Strength |
|---|---|---|
| **Source code** of the script an interpreter is running | `FastMCP(`, `StdioServerTransport`, `@modelcontextprotocol/sdk`, `import anthropic`, `chat.completions` | strong |
| **Dependencies** next to the process's working directory | `anthropic`, `openai`, `mcp`, `langchain` in `requirements.txt`, `pyproject.toml` or `package.json` | strong |
| **Connections** to a local LLM server | a process connected to `127.0.0.1:11434` (or any port a detected runtime listens on) | strong |
| **Connections** to hosted LLM APIs | `api.anthropic.com`, `api.openai.com`, `openrouter.ai` and so on, matched by resolved IP | strong |
| **Environment variable names** | `ANTHROPIC_API_KEY`, `OPENAI_BASE_URL`, `OLLAMA_HOST`, `MCP_*` (names only, values are never read) | weak |

Confidence is **high** with two or more kinds of strong signal, **medium** with one, and **low** with only env var names.

**`--probe`** is the closest thing to a definitive answer for HTTP. It sends an MCP `initialize` request (and `GET /sse`, `/api/tags`, `/v1/models`) to listeners owned by your user, on loopback only. A server that replies with a JSON-RPC `serverInfo` is an MCP server, and an OpenAI-compatible `/v1/models` response is an LLM API, whatever the process is called. It is opt-in because it makes requests to your own services.

Still invisible or uncertain:
- A **compiled stdio MCP server** (Go or Rust) with no recognizable name, not started by a known agent host, whose source cannot be read. osquery has no way to see what flows over its pipes.
- **Hosted APIs behind CDNs** whose IPs change, so egress matching can miss.
- Other users' processes, unless you run with `sudo`.

### Docker and Docker Desktop

Containers run inside a Linux VM, so their processes are invisible to host process tables. The script uses what Docker exposes on the host instead:

| What | How it's found |
|---|---|
| Running containers, published ports, images | osquery `docker_containers`, `docker_container_ports`, `docker_images` (via the Docker socket). Flagged by image name (`ollama`, `vllm`, `mcp/…`, `ai/…`), a command that mentions MCP, a published AI port, or AI-related env var **names** (values are discarded). |
| Docker Model Runner | Shows up as `com.docker.backend` listening on `127.0.0.1:12434`; models are read from `~/.docker/models/models.json`. |
| Docker MCP Toolkit | Enabled servers per profile are read from `~/.docker/mcp/mcp-toolkit.db` (read-only, the `secrets` column is never selected) and the legacy `registry.yaml`. |
| Published ports | Listeners owned by `com.docker.backend` are mapped back to the container that publishes them. With `--probe` every published TCP port of a running container is probed, which catches a custom MCP server inside a generic image. |
| `docker run -i mcp/…` (stdio) | Seen as a `docker` process under the agent host, and as a running container. |

Limits: osquery only lists **running** containers, and it needs the Docker socket to be reachable. Stdio MCP servers inside a container that has no published port can't be confirmed, only inferred from image, command or env names.

## How detection works

Everything starts as an osquery query. The script runs a few of them and classifies the rows in Python.

| Signal | osquery tables |
|---|---|
| Runtimes, agents, MCP processes and parent/child relationships | `processes` |
| Connections to LLM ports and APIs | `process_open_sockets` |
| AI-related env var names | `process_envs` (key column only) |
| Ports and bind address | `listening_ports` |
| Config files and model files | `file`, `users` |
| Installed software | `apps` (macOS), `npm_packages`, `python_packages`, `docker_containers`; Nix has no osquery table, so profile `manifest.json` / `manifest.nix` files are found with `file` and parsed (`--all-packages` also uses `nix-store -q --requisites` if the Nix CLI is installed) |

Core queries, if you want to run them yourself in `osqueryi`:

```sql
-- processes, to be matched against agent / runtime / MCP signatures
SELECT pid, parent, name, path, cmdline FROM processes;

-- what is listening, joined back to the process
SELECT p.name, p.cmdline, l.address, l.port
FROM listening_ports l JOIN processes p USING (pid) WHERE l.port != 0;

-- MCP client configs
SELECT path FROM file WHERE path = '/Users/you/Library/Application Support/Claude/claude_desktop_config.json';
```

## Limitations

- **osquery does not see network payloads.** A listening port is only a candidate until you probe it. The script cannot confirm that `/mcp` or `/sse` speaks MCP.
- **stdio servers have no port.** They are inferred from the command line (`mcp`, `fastmcp`, `@modelcontextprotocol/...`) or from being an interpreter (`node`, `python`, `uvx` and so on) under a known agent host. Servers with unusual names under an unknown host can be missed. Unrelated child processes of an agent can be listed as candidates.
- **Short-lived processes** can start and exit between scans. For continuous coverage, run the same queries through `osqueryd` with differential scheduling.
- **Remote MCP** servers reached by a client directly (a connector inside Claude or Cursor, for example) appear only as outbound TLS connections and are not detected. Servers reached through `mcp-remote` are.
- **Containers.** Docker-hosted MCP servers show up under Docker containers or as `docker run -i ...` processes, not as native processes.
- **Permissions.** Without root, osquery may hide other users' command lines. On macOS, reading some folders (`~/Library`, Desktop and so on) may need Full Disk Access for your terminal. Missing sections are reported under "Notes / warnings".

### Package listing notes

- **npm:** top-level packages from global `node_modules` (system, Homebrew, nvm, fnm, pnpm, Volta, Bun, `~/.npm-global`) and the `npx` cache (`~/.npm/_npx/*`, where `npx -y some-mcp-server` installs). Dependencies of dependencies are skipped. The `SCOPE` column says global or npx cache.
- **pip:** everything osquery's `python_packages` finds, with an `ENVIRONMENT` column (`uv tool: x`, `venv: x`, or system / user).
- **Nix:** packages from profile manifests only (`nix profile` and `nix-env`). NixOS system packages and `nix develop` shells are not listed. Without `--all-packages` the Nix list is filtered by AI-related names.
- Project-local `node_modules` and virtualenvs that no process is using are not searched. Use `--json` with `--all-packages` for large machines.

## Privacy

The script only reads local state and sends nothing anywhere. Secrets are redacted from output: flag values like `--token xyz`, `Bearer` tokens, common API-key shapes, and URL query strings and credentials are replaced with `***`. Environment variable **values** from MCP configs are never printed, only the key names. Review `--json` output before sharing it, because it still contains hostnames, usernames and file paths.

## Customizing

All signatures sit at the top of [`ai_inventory.py`](ai_inventory.py):

- `RUNTIME_RULES`, `AGENT_RULES`: process matchers (name, path, command line)
- `MCP_RE`, `BRIDGE_RE`, `INTERPRETERS`: MCP process heuristics
- `CONFIG_FILES`: config locations to parse (relative to each home directory)
- `MODEL_LOCATIONS`, `KNOWN_AI_PORTS`, `APP_RE`, `NPM_RE`, `PY_RE`: software and model discovery

## Tests

```bash
python3 -m unittest discover -s tests -v
```

These cover redaction, config parsing and process classification. They do not need osquery.
