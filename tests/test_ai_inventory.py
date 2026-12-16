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

    def test_bind_scope(self):
        self.assertEqual(ai.bind_scope("127.0.0.1"), "loopback")
        self.assertEqual(ai.bind_scope("::"), "ALL INTERFACES")


if __name__ == "__main__":
    unittest.main()
