import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import ai_inventory as ai  # noqa: E402


class RedactionTests(unittest.TestCase):
    def test_flag_values_are_redacted(self):
        self.assertEqual(ai.redact_text("srv --api-key abc123 --port 80"), "srv --api-key *** --port 80")
        self.assertIn("--token=***", ai.redact_text("srv --token=abc123"))

    def test_url_query_and_userinfo_removed(self):
        self.assertEqual(ai.sanitize_url("https://u:p@host.example:8443/mcp?token=x#f"), "https://host.example:8443/mcp")
        self.assertEqual(ai.redact_text("mcp-remote https://h/mcp?key=abc"), "mcp-remote https://h/mcp?***")

    def test_known_token_shapes(self):
        self.assertNotIn("sk-abcdefghij1234", ai.redact_text("run sk-abcdefghij1234"))


class ConfigTests(unittest.TestCase):
    def test_stdio_vs_http(self):
        stdio = ai.describe_server("fs", {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
                                          "env": {"SECRET": "hunter2"}})
        self.assertEqual(stdio["transport"], "stdio")
        self.assertEqual(stdio["env_keys"], "SECRET")
        self.assertNotIn("hunter2", str(stdio))
        http = ai.describe_server("remote", {"url": "https://x.example/mcp?key=1"})
        self.assertEqual(http["transport"], "http/sse")
        self.assertEqual(http["target"], "https://x.example/mcp")
        bridge = ai.describe_server("b", {"command": "npx", "args": ["mcp-remote", "https://x.example/mcp"]})
        self.assertEqual(bridge["transport"], "stdio->remote")

    def test_server_maps_including_claude_code_projects(self):
        data = {"mcpServers": {"a": {}}, "projects": {"/p": {"mcpServers": {"b": {}}}}}
        found = {(scope, name) for scope, m in ai.iter_server_maps(data) for name in m}
        self.assertEqual(found, {("", "a"), ("/p", "b")})

    def test_jsonc_comments_tolerated(self):
        self.assertEqual(ai._strip_jsonc('{\n // c\n "a": 1,\n}'), '{\n\n "a": 1\n}')


class YamlTests(unittest.TestCase):
    def test_hermes_style_mcp_servers(self):
        text = (
            "model: x\nmcp_servers:\n"
            "  fs:\n    command: npx\n    args: [\"-y\", \"@modelcontextprotocol/server-filesystem\", \"/tmp\"]\n"
            "    env:\n      API_KEY: hunter2\n"
            "  remote:\n    url: https://x.example/mcp\n    enabled: false\n"
            "  listed:\n    command: uvx\n    args:\n      - mcp-server-git\n"
            "other: 1\n"
        )
        servers = ai.parse_yaml_servers(text)
        self.assertEqual(set(servers), {"fs", "remote", "listed"})
        fs = ai.describe_server("fs", servers["fs"])
        self.assertEqual(fs["env_keys"], "API_KEY")
        self.assertNotIn("hunter2", str(servers))
        self.assertEqual(ai.describe_server("remote", servers["remote"])["disabled"], "yes")
        self.assertIn("mcp-server-git", ai.describe_server("listed", servers["listed"])["target"])


class HeuristicTests(unittest.TestCase):
    def test_source_and_dependency_fingerprints(self):
        self.assertTrue(ai.MCP_SRC_RE.search("from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')"))
        self.assertTrue(ai.MCP_SRC_RE.search("new StdioServerTransport()"))
        self.assertTrue(ai.LLM_SRC_RE.search("import anthropic\nclient.messages.create(model=m)"))
        self.assertFalse(ai.LLM_SRC_RE.search("print('hello world')"))
        self.assertEqual({m.group(2) for m in ai.DEP_LLM_RE.finditer('openai>=1.0\nrequests\nanthropic==0.7')}, {"openai", "anthropic"})
        self.assertEqual({m.group(2) for m in ai.DEP_MCP_RE.finditer('{"dependencies": {"@modelcontextprotocol/sdk": "^1"}}')},
                         {"@modelcontextprotocol/sdk"})
        self.assertFalse(ai.DEP_MCP_RE.search("requests\nflask"))

    def test_env_names(self):
        self.assertTrue(ai.ENV_RE.match("OPENAI_API_KEY"))
        self.assertTrue(ai.ENV_RE.match("OLLAMA_HOST"))
        self.assertFalse(ai.ENV_RE.match("STRIPE_API_KEY"))


class ClassifyTests(unittest.TestCase):
    def proc(self, pid, parent, name, cmdline, path=""):
        return {"pid": pid, "parent": parent, "name": name, "path": path or name, "cmdline": cmdline,
                "hay": f"{path or name} {cmdline}".lower()}

    def test_runtime_agent_and_stdio_child(self):
        procs = {p["pid"]: p for p in [
            self.proc(1, 0, "ollama", "ollama serve"),
            self.proc(2, 0, "claude", "claude"),
            self.proc(3, 2, "node", "node server.js"),               # child of agent, interpreter
            self.proc(4, 0, "python3", "python3 -m fastmcp run x"),  # standalone, http
        ]}
        ports = {4: [{"pid": "4", "port": "8000", "address": "0.0.0.0", "protocol": "6"}]}
        runtimes, agents, mcp = ai.classify(procs, ports)
        self.assertEqual(runtimes, {1: "Ollama"})
        self.assertEqual(agents, {2: "Claude Code"})
        kinds = {m["pid"]: m["kind"] for m in mcp}
        self.assertTrue(kinds[3].startswith("stdio"))
        self.assertTrue(kinds[4].startswith("HTTP"))

    def test_hermes_detected_but_not_its_node(self):
        procs = {p["pid"]: p for p in [
            self.proc(1, 0, "Hermes", "/x/Hermes.app/Contents/MacOS/Hermes"),
            self.proc(2, 1, "python3.11", "/x/.hermes/hermes-agent/venv/bin/python -m hermes_cli.main serve", path="/py/python3.11"),
            self.proc(3, 1, "node", "node x.js", path="/Users/u/.hermes/node/bin/node"),
        ]}
        _, agents, _ = ai.classify(procs, {})
        self.assertEqual(agents, {1: "Hermes Agent", 2: "Hermes Agent"})

    def test_bind_scope(self):
        self.assertEqual(ai.bind_scope("127.0.0.1"), "loopback")
        self.assertEqual(ai.bind_scope("::"), "ALL INTERFACES")


if __name__ == "__main__":
    unittest.main()
