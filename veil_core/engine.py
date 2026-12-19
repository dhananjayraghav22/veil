"""The agent-independent core of veil: config, vault, detection, redaction, restore.

Nothing in here knows about any particular AI agent. Adapters (veil/adapters)
and the proxy (veil/proxy.py) translate each agent's format into calls to
these functions, so every agent gets exactly the same rules.
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time

from .rules import PLACEHOLDER_RE, RULES, is_dummy

try:
    import fcntl  # POSIX only
except ImportError:  # pragma: no cover - Windows
    fcntl = None

VERSION = "0.3.0"
MAX_SCAN_CHARS = 20_000_000
BASE64_SKIP_CHARS = 200_000

# --------------------------------------------------------------------------
# Storage: ~/.veil (override with VEIL_HOME)
# --------------------------------------------------------------------------


def veil_home():
    home = os.environ.get("VEIL_HOME") or os.path.join(os.path.expanduser("~"), ".veil")
    if not os.path.isdir(home):
        os.makedirs(home, mode=0o700, exist_ok=True)
    return home


def data_path(name):
    return os.path.join(veil_home(), name)


DEFAULT_CONFIG = {
    # rule ids to switch off, e.g. ["email", "in-phone"]
    "disabled_rules": [],
    # regexes; any value fully matching one is never redacted
    "allow_patterns": [],
    # your own rules: [{"id": "internal-token", "regex": "vel_[A-Za-z0-9]{32}", "group": 0}]
    "custom_rules": [],
    # "block": stop prompts that contain secrets and give a redacted copy; "off": allow
    "prompt_mode": "block",
    # if veil crashes while checking tool output: false = let it through, true = withhold it
    "fail_closed": False,
    # block-only agents (Cursor, Windsurf, Cline): stop file reads / commands that would
    # show secrets to the model, since their output can't be cleaned
    "block_risky_reads": True,
    # Codex only lets a hook rewrite a command if the hook also approves it. Off by default,
    # so Codex keeps asking you; placeholders in Codex commands then stay literal text.
    "codex_rewrite_commands": False,
    # documents (PDF, Word, Excel...) veil can't read: "allow" lets them through, "block" holds them back
    "unreadable_documents": "allow",
    # proxy: documents with sensitive values are sent as redacted text ("redact") or the
    # request is refused ("block")
    "proxy_document_mode": "redact",
    # proxy: put real values back into model responses so tools run with them
    "proxy_restore_responses": True,
    # proxy: port for `veil.py proxy`
    "proxy_port": 8787,
    # proxy: extra upstreams, e.g. {"company": "https://llm-gateway.internal.example"}
    "proxy_upstreams": {},
}


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    p = data_path("config.json")
    if os.path.exists(p):
        try:
            with open(p) as f:
                cfg.update(json.load(f))
        except (OSError, ValueError) as e:
            print(f"veil: ignoring bad config {p}: {e}", file=sys.stderr)
    return cfg


def ensure_config_file():
    p = data_path("config.json")
    if not os.path.exists(p):
        with open(p, "w") as f:
            json.dump(DEFAULT_CONFIG, f, indent=2)
            f.write("\n")
    return p


def secret_key():
    p = data_path("key")
    if not os.path.exists(p):
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(secrets.token_hex(32))
        except FileExistsError:
            pass
    with open(p) as f:
        return bytes.fromhex(f.read().strip())


class Vault:
    """placeholder -> real value, kept on this machine only (chmod 600).

    Placeholder hashes use HMAC with a local random key, so a placeholder
    can't be used to brute-force short values like phone numbers.
    """

    def __init__(self):
        self.path = data_path("vault.json")
        self.lock_path = data_path("vault.lock")
        self.key = secret_key()
        self.data = self._read()
        self.dirty = False

    def _read(self):
        if not os.path.exists(self.path):
            return {}
        try:
            with open(self.path) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def placeholder(self, rule_id, value):
        digest = hmac.new(self.key, value.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()[:8]
        ph = "VEIL_" + re.sub(r"[^A-Z0-9]", "_", rule_id.upper()) + "_" + digest
        if self.data.get(ph) != value:
            self.data[ph] = value
            self.dirty = True
        return ph

    def get(self, ph):
        return self.data.get(ph)

    def save(self):
        if not self.dirty:
            return
        lock = open(self.lock_path, "w")
        try:
            if fcntl:
                fcntl.flock(lock, fcntl.LOCK_EX)
            merged = self._read()  # another hook may have written meanwhile
            merged.update(self.data)
            tmp = self.path + f".{os.getpid()}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(merged, f)
            os.replace(tmp, self.path)
            self.data = merged
            self.dirty = False
        finally:
            if fcntl:
                fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()


# --------------------------------------------------------------------------
# Detection
# --------------------------------------------------------------------------


def active_rules(cfg):
    disabled = set(cfg.get("disabled_rules") or [])
    rules = [r for r in RULES if r["id"] not in disabled]
    for i, cr in enumerate(cfg.get("custom_rules") or []):
        try:
            rules.insert(0, dict(
                id=cr.get("id", f"custom-{i}"),
                category=cr.get("category", "secret"),
                regex=re.compile(cr["regex"]),
                group=cr.get("group", 0),
                validate=None,
                validate_match=None,
            ))
        except (KeyError, re.error) as e:
            print(f"veil: bad custom rule {cr}: {e}", file=sys.stderr)
    return rules


def find(text, rules, allow=()):
    """Return non-overlapping findings: list of (start, end, rule_id, value)."""
    if not text or len(text) > MAX_SCAN_CHARS:
        return []
    found = []
    for prio, rule in enumerate(rules):
        g = rule["group"]
        for m in rule["regex"].finditer(text):
            try:
                value = m.group(g)
                s, e = m.span(g)
            except IndexError:
                value, (s, e) = m.group(0), m.span(0)
            if not value or s < 0:
                continue
            if is_dummy(value):
                continue
            if rule["validate"] and not rule["validate"](value):
                continue
            if rule.get("validate_match") and not rule["validate_match"](m):
                continue
            if any(a.fullmatch(value) for a in allow):
                continue
            found.append((s, e, prio, rule["id"], value))
    # longest match wins; ties go to the earlier rule
    found.sort(key=lambda f: (-(f[1] - f[0]), f[2], f[0]))
    taken, result = [], []
    for s, e, _, rid, value in found:
        if any(s < te and ts < e for ts, te in taken):
            continue
        taken.append((s, e))
        result.append((s, e, rid, value))
    result.sort()
    return result


class Redactor:
    def __init__(self, cfg=None, vault=None):
        self.cfg = cfg or load_config()
        self.rules = active_rules(self.cfg)
        self.allow = [re.compile(p) for p in self.cfg.get("allow_patterns") or []]
        self.vault = vault or Vault()
        self.events = []
        self.agent = os.environ.get("VEIL_AGENT", "")

    def scan(self, text):
        return find(text, self.rules, self.allow)

    def redact_text(self, text, source="text"):
        findings = self.scan(text)
        if not findings:
            return text, 0
        out, spans, pos, length = [], [], 0, 0
        for s, e, rid, value in findings:
            chunk = text[pos:s]
            out.append(chunk)
            length += len(chunk)
            ph = self.vault.placeholder(rid, value)
            out.append(ph)
            spans.append((length, length + len(ph), rid, ph))
            length += len(ph)
            pos = e
        out.append(text[pos:])
        new = "".join(out)
        for s, e, rid, ph in spans:
            ctx = new[max(0, s - 40):e + 40].replace("\n", " ")
            self.events.append({"ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
                                "agent": self.agent, "source": source, "rule": rid,
                                "placeholder": ph, "context": ctx})
        return new, len(findings)

    def redact_obj(self, obj, source="tool", skip_keys=(), skip_types=()):
        """Redact every string inside a JSON value, keeping its shape."""
        if isinstance(obj, str):
            if len(obj) > BASE64_SKIP_CHARS and not re.search(r"\s", obj[:5000]):
                return obj, 0  # likely image/base64 data
            return self.redact_text(obj, source)
        if isinstance(obj, list):
            total, out = 0, []
            for item in obj:
                v, n = self.redact_obj(item, source, skip_keys, skip_types)
                out.append(v)
                total += n
            return out, total
        if isinstance(obj, dict):
            if skip_types and obj.get("type") in skip_types:
                return obj, 0
            total, out = 0, {}
            for k, item in obj.items():
                if k in skip_keys:
                    out[k] = item
                    continue
                v, n = self.redact_obj(item, source, skip_keys, skip_types)
                out[k] = v
                total += n
            return out, total
        return obj, 0

    def kinds(self):
        return sorted({ev["rule"] for ev in self.events})

    def finish(self):
        self.vault.save()
        if self.events:
            p = data_path("events.jsonl")
            with open(p, "a") as f:
                for ev in self.events:
                    f.write(json.dumps(ev) + "\n")
            os.chmod(p, 0o600)
            self.events = []


def restore(text, vault, only_if_in=None, json_escape=False):
    """Swap known placeholders back to real values.

    only_if_in: restore a placeholder only when its real value already appears in
    that text (so edits never add new secrets to files).
    json_escape: the text is inside a JSON string literal (tool-call arguments).
    Returns (new_text, restored_count, left_literal_count, unknown_count).
    """
    restored = left = unknown = 0

    def sub(m):
        nonlocal restored, left, unknown
        ph = m.group(0)
        value = vault.get(ph)
        if value is None:
            unknown += 1
            return ph
        if only_if_in is not None and value not in only_if_in:
            left += 1
            return ph
        restored += 1
        return json.dumps(value)[1:-1] if json_escape else value

    return PLACEHOLDER_RE.sub(sub, text), restored, left, unknown


def mask(value):
    v = value.replace("\n", " ")
    if len(v) <= 6:
        return "*" * len(v)
    return v[:2] + "*" * min(len(v) - 4, 20) + v[-2:]


def read_text_file(path, limit=MAX_SCAN_CHARS):
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > limit:
            return None
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            text = f.read()
        return None if "\x00" in text[:4096] else text
    except OSError:
        return None
