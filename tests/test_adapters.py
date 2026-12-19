"""Each agent adapter, driven through the real CLI with that agent's hook payloads."""

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from veil_core import engine  # noqa: E402

VEIL = os.path.join(ROOT, "veil.py")
GH = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
STRIPE = "sk_live_" + "51Hq8aZxKp2Lm9Rt4Vw7"
PROMPT = f"why does this fail? curl -H 'Authorization: Bearer {GH}' https://api.github.com/user"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        os.environ["VEIL_HOME"] = os.path.join(self.home, "veil")
        self.secret_file = os.path.join(self.home, ".env")
        with open(self.secret_file, "w") as f:
            f.write(f"GITHUB_TOKEN={GH}\nPORT=3000\n")
        self.clean_file = os.path.join(self.home, "app.py")
        with open(self.clean_file, "w") as f:
            f.write("print('hello')\n")

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *args, stdin="", env=None):
        e = dict(os.environ, VEIL_HOME=os.environ["VEIL_HOME"], **(env or {}))
        e["PATH"] = "/usr/bin:/bin"  # no clipboard tools, deterministic messages
        return subprocess.run([sys.executable, VEIL, *args], input=stdin, capture_output=True,
                              text=True, env=e, timeout=30)

    def hook(self, agent, event, payload):
        p = self.run_cli("hook", agent, event, stdin=json.dumps(payload))
        self.assertNotIn("veil error", p.stderr)
        out = json.loads(p.stdout) if p.stdout.strip() else None
        return out, p.returncode, p.stderr

    def placeholder_for(self, value):
        r = engine.Redactor()
        red, _ = r.redact_text(value)
        r.finish()
        return engine.PLACEHOLDER_RE.search(red).group(0)


class CodexTests(Base):
    def test_prompt_blocked(self):
        out, _, _ = self.hook("codex", "prompt", {"prompt": PROMPT})
        self.assertEqual(out["decision"], "block")
        self.assertNotIn(GH, out["reason"])

    def test_output_replaced_via_block_reason(self):
        out, _, _ = self.hook("codex", "post-tool", {
            "tool_name": "Bash", "tool_input": {"command": "cat .env"},
            "tool_response": f"GITHUB_TOKEN={GH}\nPORT=3000\n"})
        self.assertEqual(out["decision"], "block")
        self.assertNotIn(GH, out["reason"])
        self.assertIn("PORT=3000", out["reason"])

    def test_clean_output_untouched(self):
        out, _, _ = self.hook("codex", "post-tool", {"tool_name": "Bash", "tool_response": "ok"})
        self.assertIsNone(out)

    def test_command_rewrite_off_by_default(self):
        ph = self.placeholder_for(GH)
        out, _, _ = self.hook("codex", "pre-tool", {"tool_name": "Bash", "tool_input": {"command": f"echo {ph}"}})
        self.assertIsNone(out)

    def test_command_rewrite_when_enabled(self):
        ph = self.placeholder_for(GH)
        with open(engine.data_path("config.json"), "w") as f:
            json.dump({"codex_rewrite_commands": True}, f)
        out, _, _ = self.hook("codex", "pre-tool", {"tool_name": "Bash", "tool_input": {"command": f"echo {ph}"}})
        h = out["hookSpecificOutput"]
        self.assertEqual(h["permissionDecision"], "allow")
        self.assertIn("exec --", h["updatedInput"]["command"])
        self.assertNotIn(GH, h["updatedInput"]["command"])

    def test_apply_patch_keeps_existing_secret_only(self):
        ph_gh = self.placeholder_for(GH)
        ph_st = self.placeholder_for(STRIPE)
        with open(engine.data_path("config.json"), "w") as f:
            json.dump({"codex_rewrite_commands": True}, f)
        patch = ("*** Begin Patch\n*** Update File: .env\n@@\n"
                 f"-GITHUB_TOKEN={ph_gh}\n+GH_TOKEN={ph_gh}\n+STRIPE={ph_st}\n*** End Patch")
        out, _, _ = self.hook("codex", "pre-tool", {"tool_name": "apply_patch", "tool_input": {"command": patch}})
        cmd = out["hookSpecificOutput"]["updatedInput"]["command"]
        self.assertIn(f"-GITHUB_TOKEN={GH}", cmd)
        self.assertIn(f"+GH_TOKEN={GH}", cmd)
        self.assertIn(f"+STRIPE={ph_st}", cmd)


class GeminiTests(Base):
    def test_prompt_denied(self):
        out, _, _ = self.hook("gemini", "prompt", {"prompt": PROMPT})
        self.assertEqual(out["decision"], "deny")
        self.assertNotIn(GH, out["systemMessage"])

    def test_after_tool_replaces_result(self):
        out, _, _ = self.hook("gemini", "post-tool", {
            "tool_name": "read_file", "tool_response": {"llmContent": f"KEY={STRIPE}", "returnDisplay": "x"}})
        self.assertEqual(out["decision"], "deny")
        self.assertNotIn(STRIPE, out["reason"])
        self.assertIn("VEIL_STRIPE_KEY_", out["reason"])

    def test_before_tool_rewrites_shell(self):
        ph = self.placeholder_for(GH)
        out, _, _ = self.hook("gemini", "pre-tool", {"tool_name": "run_shell_command",
                                                     "tool_input": {"command": f"curl -H 'x: {ph}' x"}})
        self.assertIn("exec --", out["hookSpecificOutput"]["tool_input"]["command"])

    def test_replace_restores_existing(self):
        ph = self.placeholder_for(GH)
        out, _, _ = self.hook("gemini", "pre-tool", {"tool_name": "replace", "tool_input": {
            "file_path": self.secret_file, "old_string": f"GITHUB_TOKEN={ph}", "new_string": f"GH={ph}"}})
        ti = out["hookSpecificOutput"]["tool_input"]
        self.assertEqual(ti["old_string"], f"GITHUB_TOKEN={GH}")
        self.assertEqual(ti["new_string"], f"GH={GH}")


class CopilotTests(Base):
    def test_post_tool_modified_result(self):
        out, _, _ = self.hook("copilot", "post-tool", {
            "toolName": "bash", "toolArgs": json.dumps({"command": "cat .env"}),
            "toolResult": {"resultType": "success", "textResultForLlm": f"GITHUB_TOKEN={GH}"}})
        self.assertEqual(out["modifiedResult"]["resultType"], "success")
        self.assertNotIn(GH, out["modifiedResult"]["textResultForLlm"])

    def test_vscode_shape(self):
        out, _, _ = self.hook("copilot", "post-tool", {
            "tool_name": "bash", "tool_input": {},
            "tool_result": {"result_type": "success", "text_result_for_llm": f"k={STRIPE}"}})
        self.assertNotIn(STRIPE, out["modifiedResult"]["textResultForLlm"])

    def test_pre_tool_modified_args(self):
        ph = self.placeholder_for(GH)
        out, _, _ = self.hook("copilot", "pre-tool", {"toolName": "bash",
                                                      "toolArgs": json.dumps({"command": f"echo {ph}"})})
        self.assertIn("exec --", out["modifiedArgs"]["command"])

    def test_prompt_logged_not_blocked(self):
        out, code, err = self.hook("copilot", "prompt", {"prompt": PROMPT})
        self.assertEqual(code, 0)
        self.assertIn("logged", err)
        self.assertNotIn(GH, out["modifiedPrompt"])


class CursorTests(Base):
    def test_prompt_blocked(self):
        out, _, _ = self.hook("cursor", "prompt", {"prompt": PROMPT})
        self.assertIs(out["continue"], False)
        self.assertNotIn(GH, out["user_message"])

    def test_clean_prompt_continues(self):
        out, _, _ = self.hook("cursor", "prompt", {"prompt": "refactor OrderService"})
        self.assertIs(out["continue"], True)

    def test_read_file_with_secret_denied(self):
        out, _, _ = self.hook("cursor", "read-file", {"file_path": self.secret_file,
                                                      "content": open(self.secret_file).read()})
        self.assertEqual(out["permission"], "deny")
        out, _, _ = self.hook("cursor", "read-file", {"file_path": self.clean_file, "content": "print(1)"})
        self.assertEqual(out["permission"], "allow")

    def test_risky_shell_denied(self):
        out, _, _ = self.hook("cursor", "shell", {"command": f"cd {self.home} && cat .env", "cwd": "/"})
        self.assertEqual(out["permission"], "deny")
        self.assertIn(".env", out["agent_message"])
        out, _, _ = self.hook("cursor", "shell", {"command": "ls -la", "cwd": self.home})
        self.assertEqual(out["permission"], "allow")

    def test_mcp_output_redacted(self):
        out, _, _ = self.hook("cursor", "post-tool", {"tool_name": "MCP:github", "tool_output":
                                                      json.dumps({"token": GH})})
        self.assertNotIn(GH, json.dumps(out["updated_mcp_tool_output"]))

    def test_non_mcp_output_warns(self):
        out, _, _ = self.hook("cursor", "post-tool", {"tool_name": "Shell", "tool_output": f"x {GH}"})
        self.assertIn("Do not repeat", out["additional_context"])

    def test_disable_read_blocking(self):
        with open(engine.data_path("config.json"), "w") as f:
            json.dump({"block_risky_reads": False}, f)
        out, _, _ = self.hook("cursor", "read-file", {"file_path": self.secret_file, "content": f"T={GH}"})
        self.assertEqual(out["permission"], "allow")


class WindsurfTests(Base):
    def test_prompt_exit_2(self):
        _, code, err = self.hook("windsurf", "prompt", {"agent_action_name": "pre_user_prompt",
                                                        "tool_info": {"user_prompt": PROMPT}})
        self.assertEqual(code, 2)
        self.assertNotIn(GH, err)

    def test_read_and_command(self):
        _, code, _ = self.hook("windsurf", "read-file", {"tool_info": {"file_path": self.secret_file}})
        self.assertEqual(code, 2)
        _, code, _ = self.hook("windsurf", "read-file", {"tool_info": {"file_path": self.clean_file}})
        self.assertEqual(code, 0)
        _, code, _ = self.hook("windsurf", "shell", {"tool_info": {"command_line": "head -5 .env", "cwd": self.home}})
        self.assertEqual(code, 2)


class ClineTests(Base):
    def test_prompt_cancel(self):
        out, _, _ = self.hook("cline", "prompt", {"hookName": "UserPromptSubmit",
                                                  "userPromptSubmit": {"prompt": PROMPT}})
        self.assertIs(out["cancel"], True)

    def test_read_file_cancel(self):
        out, _, _ = self.hook("cline", "pre-tool", {"workspaceRoots": [self.home], "preToolUse": {
            "toolName": "read_file", "parameters": {"path": ".env"}}})
        self.assertIs(out["cancel"], True)
        out, _, _ = self.hook("cline", "pre-tool", {"workspaceRoots": [self.home], "preToolUse": {
            "toolName": "execute_command", "parameters": {"command": "npm test"}}})
        self.assertIs(out["cancel"], False)


class EnvDumpTests(Base):
    def test_printenv_blocked_when_env_has_secret(self):
        p = self.run_cli("hook", "cursor", "shell", stdin=json.dumps({"command": "printenv"}),
                         env={"STRIPE_KEY": STRIPE})
        self.assertEqual(json.loads(p.stdout)["permission"], "deny")


class InstallTests(Base):
    def _paths(self, agent):
        return os.path.join(self.home, f"{agent}.json")

    def test_nested_and_flat_installs_are_idempotent_and_reversible(self):
        existing = {"hooks": {"PreToolUse": [{"matcher": "Edit", "hooks": [{"type": "command", "command": "fmt"}]}]},
                    "theme": "dark"}
        for agent in ("claude", "codex", "gemini"):
            path = self._paths(agent)
            with open(path, "w") as f:
                json.dump(existing, f)
            for _ in range(2):
                self.assertEqual(self.run_cli("install", agent, "--settings", path).returncode, 0)
            data = json.load(open(path))
            self.assertEqual(data["theme"], "dark")
            blob = json.dumps(data)
            self.assertEqual(blob.count(f"hook {agent} pre-tool"), 1)
            self.run_cli("uninstall", agent, "--settings", path)
            self.assertEqual(json.load(open(path)), existing)

    def test_cursor_and_windsurf(self):
        for agent, key in (("cursor", "beforeReadFile"), ("windsurf", "pre_read_code")):
            path = self._paths(agent)
            with open(path, "w") as f:
                json.dump({"version": 1, "hooks": {key: [{"command": "audit.sh"}]}}, f)
            self.run_cli("install", agent, "--settings", path)
            self.run_cli("install", agent, "--settings", path)
            data = json.load(open(path))
            self.assertEqual(len(data["hooks"][key]), 2)
            self.run_cli("uninstall", agent, "--settings", path)
            self.assertEqual(json.load(open(path))["hooks"][key], [{"command": "audit.sh"}])

    def test_copilot_own_file(self):
        path = self._paths("copilot")
        self.run_cli("install", "copilot", "--settings", path)
        data = json.load(open(path))
        self.assertEqual(data["version"], 1)
        self.assertIn("hook copilot post-tool", data["hooks"]["postToolUse"][0]["bash"])

    def test_cline_scripts(self):
        d = os.path.join(self.home, "clinehooks")
        os.makedirs(d)
        with open(os.path.join(d, "TaskStart"), "w") as f:
            f.write("#!/bin/sh\necho mine\n")
        self.run_cli("install", "cline", "--settings", d)
        pre = os.path.join(d, "PreToolUse")
        self.assertTrue(os.stat(pre).st_mode & stat.S_IXUSR)
        self.assertIn("mine", open(os.path.join(d, "TaskStart")).read())  # not overwritten
        self.run_cli("uninstall", "cline", "--settings", d)
        self.assertFalse(os.path.exists(pre))
        self.assertTrue(os.path.exists(os.path.join(d, "TaskStart")))

    def test_agents_and_doctor_run(self):
        self.assertIn("Codex", self.run_cli("agents").stdout)
        self.assertEqual(self.run_cli("doctor").returncode, 0)


if __name__ == "__main__":
    unittest.main()
