"""Tests for veil. Run with:  python3 -m unittest discover -s tests -v"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from veil_core import rules  # noqa: E402
from veil_core import engine  # noqa: E402

VEIL = os.path.join(ROOT, "veil.py")

GH = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
AWS_ID = "AKIA" + "Q3EGRT5YHJ7UKI9O"
STRIPE = "sk_live_" + "51Hq8aZxKp2Lm9Rt4Vw7"
RZP = "rzp_live_" + "Kq8Zx2Lm9Rt4Vw"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"


def aadhaar():
    base = "23456789012"
    return base + rules.verhoeff_check_digit(base)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["VEIL_HOME"] = self.tmp.name
        self.veil = engine

    def tearDown(self):
        self.tmp.cleanup()

    def ids(self, text):
        red = self.veil.Redactor()
        return [f[2] for f in self.veil.find(text, red.rules, red.allow)]

    def run_cli(self, *args, stdin=""):
        env = dict(os.environ, VEIL_HOME=self.tmp.name)
        return subprocess.run([sys.executable, VEIL, *args], input=stdin,
                              capture_output=True, text=True, env=env, timeout=30)

    def hook(self, event_name, payload, agent=None):
        args = ("hook", agent, event_name) if agent else ("hook", event_name)
        p = self.run_cli(*args, stdin=json.dumps(payload))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("veil error", p.stderr)
        return json.loads(p.stdout) if p.stdout.strip() else None


class DetectionTests(Base):
    def test_secrets(self):
        cases = {
            GH: "github-token",
            AWS_ID: "aws-access-key-id",
            STRIPE: "stripe-key",
            RZP: "razorpay-key",
            JWT: "jwt",
            "AIza" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY": "google-api-key",
            "glpat-" + "xK9mP2qR7sT4vW8yZ1aB": "gitlab-token",
            "xoxb-" + "1234567890-abcdefghijkl": "slack-token",
        }
        for value, rid in cases.items():
            with self.subTest(rid=rid):
                self.assertEqual(self.ids(f"value: {value} end"), [rid])

    def test_curl_bearer(self):
        cmd = "curl -H 'Authorization: Bearer abc123XYZ987def456GHI' https://api.velocity.in/v1/orders"
        self.assertEqual(self.ids(cmd), ["bearer-token"])

    def test_curl_header_api_key(self):
        cmd = 'curl -H "x-api-key: 9f8e7d6c5b4a39281706" https://x.io'
        self.assertEqual(self.ids(cmd), ["header-secret"])

    def test_db_url_only_password(self):
        text = "DATABASE_URL=postgres://app:S3cr3tPa55@db.internal:5432/shop"
        r = self.veil.active_rules(self.veil.load_config())
        f = self.veil.find(text, r)
        self.assertEqual([(x[2], x[3]) for x in f], [("db-password", "S3cr3tPa55")])

    def test_private_key(self):
        pk = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nabc\n-----END RSA PRIVATE KEY-----"
        self.assertEqual(self.ids(pk), ["private-key"])

    def test_generic_assignment(self):
        self.assertEqual(self.ids("API_KEY=q8Zx2Lm9Rt4Vw7Kp"), ["generic-secret"])
        self.assertEqual(self.ids('"password": "Summer@2024!x"'), ["generic-secret"])

    def test_generic_not_references(self):
        for text in [
            "API_KEY=$API_KEY",
            "token = process.env.TOKEN",
            "password: string",
            "secret = os.environ['SECRET']",
            "token = request.headers.get",
            "const token = getToken()",
            "API_KEY=your_api_key_here",
            "password=changeme",
        ]:
            with self.subTest(text=text):
                self.assertEqual(self.ids(text), [])

    def test_aws_docs_example_ignored(self):
        self.assertEqual(self.ids("AKIAIOSFODNN7EXAMPLE"), [])

    def test_indian_pii(self):
        a = aadhaar()
        self.assertEqual(self.ids(f"aadhaar {a}"), ["aadhaar"])
        self.assertEqual(self.ids(f"aadhaar {a[:4]} {a[4:8]} {a[8:]}"), ["aadhaar"])
        self.assertEqual(self.ids("PAN: ABCPE1234F"), ["pan"])
        self.assertEqual(self.ids("GSTIN 27ABCPE1234F1Z5"), ["gstin"])
        self.assertEqual(self.ids("pay to rahul.k@okhdfcbank"), ["upi-id"])
        self.assertEqual(self.ids("card 4539 1488 0343 6467"), ["card-number"])
        self.assertEqual(self.ids("mail priya.sharma@gmail.com"), ["email"])

    def test_phones(self):
        for p in ["9876543210", "+91 98765 43210", "+91-9876543210", "09876543210", "98765-43210"]:
            with self.subTest(p=p):
                self.assertEqual(self.ids(f"call {p}."), ["in-phone"])

    def test_aadhaar_needs_checksum(self):
        a = aadhaar()
        bad = a[:-1] + str((int(a[-1]) + 1) % 10)
        self.assertNotIn("aadhaar", self.ids(bad))

    def test_no_false_positives(self):
        for text in [
            "created_at 1734567890 and 1734567890123",
            "id 550e8400-e29b-41d4-a716-446655440000",
            "version 1.9876543210",
            "git@github.com:velocity/shazam.git",
            "icon@2x.png",
            "sha 4f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a",
            "user@example.com",
            "Basic understanding of things",
            "port 8080, count 12345",
        ]:
            with self.subTest(text=text):
                self.assertEqual(self.ids(text), [])

    def test_placeholders_not_redacted_again(self):
        self.assertEqual(self.ids("TOKEN=VEIL_GITHUB_TOKEN_1a2b3c4d"), [])


class RedactRestoreTests(Base):
    def test_roundtrip_and_stable_placeholder(self):
        r = self.veil.Redactor()
        text = f"token {GH} and again {GH}, phone 9876543210"
        out, n = r.redact_text(text)
        r.finish()
        self.assertEqual(n, 3)
        self.assertNotIn(GH, out)
        self.assertNotIn("9876543210", out)
        phs = self.veil.PLACEHOLDER_RE.findall(out)
        self.assertEqual(phs[0], phs[1])
        back, restored, _, _ = self.veil.restore(out, self.veil.Vault())
        self.assertEqual(back, text)
        self.assertEqual(restored, 3)

    def test_vault_file_private(self):
        r = self.veil.Redactor()
        r.redact_text(GH)
        r.finish()
        mode = os.stat(os.path.join(self.tmp.name, "vault.json")).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_events_log_has_no_raw_values(self):
        r = self.veil.Redactor()
        r.redact_text(f"x {GH} y {aadhaar()}")
        r.finish()
        with open(os.path.join(self.tmp.name, "events.jsonl")) as f:
            log = f.read()
        self.assertNotIn(GH, log)
        self.assertNotIn(aadhaar(), log)

    def test_redact_obj_keeps_shape(self):
        r = self.veil.Redactor()
        obj = {"stdout": f"key={STRIPE}\n", "stderr": "", "interrupted": False, "isImage": False}
        new, n = r.redact_obj(obj)
        self.assertEqual(n, 1)
        self.assertEqual(set(new), set(obj))
        self.assertIs(new["interrupted"], False)
        self.assertNotIn(STRIPE, new["stdout"])

    def test_disabled_rule_and_allow_pattern(self):
        with open(os.path.join(self.tmp.name, "config.json"), "w") as f:
            json.dump({"disabled_rules": ["email"], "allow_patterns": ["9876543210"]}, f)
        self.assertEqual(self.ids("a@gmail.com 9876543210"), [])

    def test_custom_rule(self):
        with open(os.path.join(self.tmp.name, "config.json"), "w") as f:
            json.dump({"custom_rules": [{"id": "velocity-token", "regex": r"vel_[a-z0-9]{12}"}]}, f)
        self.assertEqual(self.ids("t=vel_abc123def456 "), ["velocity-token"])


class HookTests(Base):
    def test_session_start(self):
        out = self.hook("session-start", {"hook_event_name": "SessionStart"})
        self.assertIn("veil is active", out["hookSpecificOutput"]["additionalContext"])

    def test_post_tool_bash(self):
        out = self.hook("post-tool", {
            "tool_name": "Bash", "tool_input": {"command": "cat .env"},
            "tool_response": {"stdout": f"GITHUB_TOKEN={GH}\nPORT=3000\n", "stderr": "",
                              "interrupted": False, "isImage": False}})
        upd = out["hookSpecificOutput"]["updatedToolOutput"]
        self.assertNotIn(GH, upd["stdout"])
        self.assertIn("PORT=3000", upd["stdout"])
        self.assertIn("VEIL_GITHUB_TOKEN_", upd["stdout"])

    def test_post_tool_read_and_string_response(self):
        out = self.hook("post-tool", {
            "tool_name": "Read", "tool_input": {"file_path": "/x/.env"},
            "tool_response": f"1\tSTRIPE_KEY={STRIPE}\n2\tDEBUG=true"})
        self.assertNotIn(STRIPE, out["hookSpecificOutput"]["updatedToolOutput"])

    def test_post_tool_clean_output_untouched(self):
        out = self.hook("post-tool", {"tool_name": "Bash",
                                      "tool_response": {"stdout": "all tests passed", "stderr": ""}})
        self.assertIsNone(out)

    def test_prompt_blocked_and_redacted(self):
        with open(os.path.join(self.tmp.name, "config.json"), "w") as f:
            json.dump({}, f)
        prompt = f"why does this fail? curl -H 'Authorization: Bearer {GH}' https://api.github.com/user"
        out = self.hook("prompt", {"prompt": prompt})
        self.assertEqual(out["decision"], "block")
        self.assertTrue(out["hookSpecificOutput"]["suppressOriginalPrompt"])
        self.assertNotIn(GH, out["reason"])

    def test_prompt_clean_passes(self):
        self.assertIsNone(self.hook("prompt", {"prompt": "add a unit test for OrderService"}))

    def test_pre_tool_bash_wraps_and_exec_substitutes(self):
        r = self.veil.Redactor()
        red, _ = r.redact_text(f"token {GH}")
        r.finish()
        ph = self.veil.PLACEHOLDER_RE.search(red).group(0)
        cmd = f"echo \"got {ph}\" | wc -c"
        out = self.hook("pre-tool", {"tool_name": "Bash", "tool_input": {"command": cmd, "description": "d"}})
        new = out["hookSpecificOutput"]["updatedInput"]
        self.assertNotIn(GH, new["command"])
        self.assertEqual(new["description"], "d")
        self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
        # run the rewritten command the way Claude Code would
        env = dict(os.environ, VEIL_HOME=self.tmp.name)
        p = subprocess.run(["bash", "-c", new["command"]], capture_output=True, text=True, env=env)
        self.assertEqual(p.stdout.strip(), str(len(f"got {GH}") + 1))

    def test_pre_tool_bash_without_placeholders_untouched(self):
        self.assertIsNone(self.hook("pre-tool", {"tool_name": "Bash", "tool_input": {"command": "ls"}}))

    def test_edit_restores_existing_secret_only(self):
        r = self.veil.Redactor()
        red, _ = r.redact_text(f"GITHUB_TOKEN={GH}\nSTRIPE={STRIPE}")
        r.finish()
        ph_gh, ph_st = self.veil.PLACEHOLDER_RE.findall(red)
        path = os.path.join(self.tmp.name, ".env")
        with open(path, "w") as f:
            f.write(f"GITHUB_TOKEN={GH}\nPORT=3000\n")
        out = self.hook("pre-tool", {"tool_name": "Edit", "tool_input": {
            "file_path": path,
            "old_string": f"GITHUB_TOKEN={ph_gh}",
            "new_string": f"GH_TOKEN={ph_gh}\nSTRIPE={ph_st}"}})
        upd = out["hookSpecificOutput"]["updatedInput"]
        self.assertEqual(upd["old_string"], f"GITHUB_TOKEN={GH}")
        self.assertIn(f"GH_TOKEN={GH}", upd["new_string"])   # existing secret kept
        self.assertIn(f"STRIPE={ph_st}", upd["new_string"])  # new secret not written
        self.assertIn("literal text", out["hookSpecificOutput"]["additionalContext"])

    def test_write_preserves_secrets_on_rewrite(self):
        r = self.veil.Redactor()
        red, _ = r.redact_text(f"KEY={STRIPE}")
        r.finish()
        ph = self.veil.PLACEHOLDER_RE.search(red).group(0)
        path = os.path.join(self.tmp.name, "conf.env")
        with open(path, "w") as f:
            f.write(f"KEY={STRIPE}\n")
        out = self.hook("pre-tool", {"tool_name": "Write", "tool_input": {
            "file_path": path, "content": f"KEY={ph}\nDEBUG=1\n"}})
        self.assertEqual(out["hookSpecificOutput"]["updatedInput"]["content"], f"KEY={STRIPE}\nDEBUG=1\n")


class InstallTests(Base):
    def test_install_merges_and_uninstall_restores(self):
        settings = os.path.join(self.tmp.name, "settings.json")
        existing = {"model": "opus", "hooks": {"PostToolUse": [
            {"matcher": "Edit", "hooks": [{"type": "command", "command": "prettier --write"}]}]}}
        with open(settings, "w") as f:
            json.dump(existing, f)
        for _ in range(2):  # idempotent
            p = self.run_cli("install", "claude", "--settings", settings)
            self.assertEqual(p.returncode, 0, p.stderr)
        with open(settings) as f:
            s = json.load(f)
        self.assertEqual(s["model"], "opus")
        self.assertEqual(len(s["hooks"]["PostToolUse"]), 2)
        self.assertEqual(len(s["hooks"]["PreToolUse"]), 1)
        self.run_cli("uninstall", "claude", "--settings", settings)
        with open(settings) as f:
            self.assertEqual(json.load(f), existing)


if __name__ == "__main__":
    unittest.main()
