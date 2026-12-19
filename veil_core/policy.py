"""What veil decides, independent of any agent.

Every adapter asks the same questions here:
  check_prompt        - does this prompt contain something that must not be sent?
  redact_output       - clean a tool result before the model sees it
  wrap_command        - let a shell command use placeholders (filled in at run time)
  restore_for_edit    - keep existing secrets intact when the model edits a file
  restore_patch       - same, for unified-diff style patches (Codex apply_patch)
  file_risk           - would reading this file show secrets to the model?
  command_risk        - would this command print secrets (for agents whose output
                        can't be cleaned)?
"""

import os
import shlex
import shutil
import subprocess
import sys

import re

from . import documents
from .engine import (PLACEHOLDER_RE, Redactor, Vault, data_path, load_config, read_text_file,
                     restore)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VEIL_SCRIPT = os.path.join(ROOT, "veil.py")

SESSION_CONTEXT = (
    "veil is active in this session. Secrets and personal data (API keys, tokens, "
    "passwords, private keys, Aadhaar, PAN, GSTIN, phone numbers, UPI IDs, emails, "
    "card numbers) are replaced with placeholders like VEIL_GITHUB_TOKEN_1a2b3c4d "
    "before you see them.\n"
    "- Treat placeholders as opaque. Do not try to guess, decode or recover the real "
    "values, and do not re-run commands just to see them.\n"
    "- You may use a placeholder inside a shell command exactly as written. Where "
    "supported, veil fills in the real value when the command runs.\n"
    "- When editing a file, placeholders for values already in that file are restored. "
    "New secrets are never written into files: in code, read them from environment "
    "variables instead.\n"
    "- If veil blocks a file or command, don't work around it. Tell the user what you need."
)

BLOCKED_READ_NOTE = (
    "veil blocked this because it would show {n} sensitive value(s) ({kinds}) to the "
    "AI model, and this agent can't redact them. Use environment variables instead of "
    "reading the values, or ask the user."
)


# --------------------------------------------------------------------------
# Files and documents
# --------------------------------------------------------------------------


class FileCheck:
    """Result of checking one file before the model sees it."""

    def __init__(self, path, count=0, kinds=(), is_document=False, readable=True,
                 copy=None, error=""):
        self.path, self.count, self.kinds = path, count, list(kinds)
        self.is_document, self.readable, self.copy, self.error = is_document, readable, copy, error

    @property
    def blocked(self):
        if self.count:
            return True
        return self.is_document and not self.readable and \
            load_config().get("unreadable_documents", "allow") == "block"

    def note(self):
        name = os.path.basename(self.path)
        if self.count:
            msg = f"{name} contains {self.count} sensitive value(s) ({', '.join(self.kinds)})."
            if self.copy:
                msg += f" A redacted text copy is at {self.copy}: use that instead."
            return msg
        if self.blocked:
            return (f"{name} is a document veil couldn't read ({self.error}), so it was held back. "
                    "Set unreadable_documents to \"allow\" in the veil config to let such files through.")
        return ""


def _resolve(path, cwd=None):
    if not path:
        return ""
    path = os.path.expanduser(path)
    if cwd and not os.path.isabs(path):
        path = os.path.join(cwd, path)
    return os.path.normpath(path)


def check_file(path, cwd=None, make_copy=True, content=None):
    """Scan a file (text or document) for sensitive values.

    For documents with findings, writes a redacted text copy to ~/.veil/redacted/
    (owner-only) that the agent can read instead.
    """
    path = _resolve(path, cwd)
    is_doc = bool(path) and os.path.isfile(path) and documents.is_document_path(path)
    if content is not None and not is_doc:
        text = content
    elif not path or not os.path.isfile(path):
        return FileCheck(path)
    elif is_doc:
        ex = documents.extract_path(path)
        if not ex.ok:
            return FileCheck(path, is_document=True, readable=False, error=ex.error)
        text = ex.text
    else:
        text = read_text_file(path)
        if text is None:
            return FileCheck(path)
    r = Redactor()
    redacted, n = r.redact_text(text, "document" if is_doc else "file")
    kinds = r.kinds()
    copy = None
    if n and is_doc and make_copy:
        st = os.stat(path)
        out_dir = data_path("redacted")
        os.makedirs(out_dir, mode=0o700, exist_ok=True)
        copy = os.path.join(out_dir, documents.redacted_copy_name(path, f"{path}:{st.st_mtime_ns}:{st.st_size}"))
        fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(f"[Redacted by veil from {os.path.basename(path)}. Sensitive values are replaced "
                    f"with placeholders. Layout is not preserved.]\n\n{redacted}")
    r.finish()
    return FileCheck(path, n, kinds, is_doc, True, copy)


def guard_document_read(path, cwd=None):
    """For agents that can block a read: returns a reason to block, or "" to allow.

    Only documents are checked here; plain text files are redacted after the read.
    """
    p = _resolve(path, cwd)
    if not p or not os.path.isfile(p) or not documents.is_document_path(p):
        return ""
    fc = check_file(p)
    return f"veil blocked reading this document. {fc.note()}" if fc.blocked else ""


_DOC_EXT = "|".join(sorted(e[1:] for e in documents.DOC_EXTENSIONS | documents.TEXT_EXTENSIONS))
_REF_RE = re.compile(
    r"@(\"[^\"]+\"|'[^']+'|[^\s]+)"
    r"|(?:(?<=\s)|^)([\"'])((?:~|\.{1,2})?/[^\"']+)\2"
    r"|(?:(?<=\s)|^)((?:~|\.{1,2})?/[^\s\"'<>|]+)"
    r"|(?:(?<=\s)|^)([\w.\-]+(?:/[\w.\-]+)*\.(?:" + _DOC_EXT + r"))(?=[\s.,;:)!?]|$)",
    re.IGNORECASE)


def referenced_files(text, cwd=None, limit=20):
    """Files a prompt points at: @mentions, quoted or bare paths, file names with known extensions."""
    seen, out = set(), []
    for m in _REF_RE.finditer(text or ""):
        cand = next(g for g in (m.group(1), m.group(3), m.group(4), m.group(5)) if g)
        cand = cand.strip("\"'").rstrip(".,;:)!?")
        p = _resolve(cand, cwd)
        if p and p not in seen and os.path.isfile(p):
            seen.add(p)
            out.append(p)
            if len(out) >= limit:
                break
    return out


def self_cmd():
    return f"{shlex.quote(sys.executable)} {shlex.quote(VEIL_SCRIPT)}"


# --------------------------------------------------------------------------
# Prompts
# --------------------------------------------------------------------------


class PromptResult:
    def __init__(self, count, kinds, redacted, copied, files=()):
        self.count, self.kinds, self.redacted, self.copied = count, kinds, redacted, copied
        self.files = [f for f in files if f.blocked]

    @property
    def blocked(self):
        return self.count > 0 or bool(self.files)

    def message(self):
        parts = []
        if self.count:
            how = ("A redacted copy is on your clipboard. Paste it and send again."
                   if self.copied else
                   "Send this redacted version instead:\n\n" + self.redacted + "\n")
            parts.append(f"veil stopped this prompt: it contains {self.count} sensitive value(s) "
                         f"({', '.join(self.kinds)}). {how}")
        if self.files:
            parts.append(("veil stopped this prompt because of an attached or mentioned file:"
                          if not self.count else "Attached or mentioned files:"))
            parts += [f"  - {f.note()}" for f in self.files]
        return "\n".join(parts)


def copy_to_clipboard(text):
    for cmd in (["pbcopy"], ["wl-copy"], ["xclip", "-selection", "clipboard"], ["clip"]):
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, input=text.encode(), check=True, timeout=5)
                return True
            except (OSError, subprocess.SubprocessError):
                continue
    return False


def check_prompt(text, cwd=None, attachments=()):
    """Check prompt text plus any files it mentions or has attached."""
    cfg = load_config()
    if cfg.get("prompt_mode", "block") == "off":
        return PromptResult(0, [], text, False)
    files = []
    paths = list(referenced_files(text, cwd)) + [_resolve(a, cwd) for a in attachments if a]
    for path in dict.fromkeys(paths):
        files.append(check_file(path))
    n, kinds, redacted, copied = 0, [], text, False
    if text:
        r = Redactor(cfg)
        redacted, n = r.redact_text(text, "prompt")
        kinds = r.kinds()
        r.finish()
        if n:
            copied = copy_to_clipboard(redacted)
    return PromptResult(n, kinds, redacted, copied, files)


# --------------------------------------------------------------------------
# Tool output
# --------------------------------------------------------------------------


def redact_output(obj, source="tool"):
    """Returns (new_obj, count). Raises on internal error (adapter decides fail mode)."""
    r = Redactor()
    new, n = r.redact_obj(obj, source)
    r.finish()
    return new, n


def output_to_text(obj):
    """Flatten a tool result into text, for agents that only accept a string."""
    if isinstance(obj, str):
        return obj
    if isinstance(obj, dict):
        parts = []
        for key in ("output", "stdout", "llmContent", "content", "text", "result", "stderr", "error"):
            v = obj.get(key)
            if isinstance(v, str) and v:
                parts.append(v if key not in ("stderr", "error") else f"[{key}]\n{v}")
            elif isinstance(v, list):
                parts.append(output_to_text(v))
        if parts:
            return "\n".join(parts)
    if isinstance(obj, list):
        return "\n".join(output_to_text(x) if not isinstance(x, dict) or "text" not in x
                         else x["text"] for x in obj)
    import json
    return json.dumps(obj, ensure_ascii=False)


# --------------------------------------------------------------------------
# Commands and edits
# --------------------------------------------------------------------------


def wrap_command(cmd):
    """If cmd uses known placeholders, return a command that fills them in at run time.

    Returns (new_cmd_or_None, restored_count, unknown_count). The returned command
    never contains the real values.
    """
    if not cmd or not PLACEHOLDER_RE.search(cmd):
        return None, 0, 0
    _, restored, _, unknown = restore(cmd, Vault())
    if not restored:
        return None, 0, unknown
    return f"{self_cmd()} exec -- {shlex.quote(cmd)}", restored, unknown


def run_with_placeholders(cmd):
    real, _, _, unknown = restore(cmd, Vault())
    if unknown:
        print(f"veil: {unknown} unknown placeholder(s) left as text", file=sys.stderr)
    shell = shutil.which("bash") or "/bin/sh"
    os.execv(shell, [shell, "-c", real])


class EditRestorer:
    """Restore placeholders in an edit, without adding new secrets to the file."""

    def __init__(self, path):
        self.vault = Vault()
        self.current = (read_text_file(path) or "") if path else ""
        self.changed = 0
        self.left = 0

    def old(self, s):
        if not isinstance(s, str):
            return s
        new, n, _, _ = restore(s, self.vault)
        self.changed += n
        return new

    def new(self, s, also_existing=""):
        if not isinstance(s, str):
            return s
        new, n, left, _ = restore(s, self.vault, only_if_in=self.current + "\n" + also_existing)
        self.changed += n
        self.left += left
        return new

    def note(self, path):
        if not self.left:
            return ""
        return (f"veil wrote {self.left} placeholder(s) into {path} as literal text, because "
                "their real values are not already in that file. If this is code, read the "
                "secret from an environment variable instead.")


def restore_patch(patch):
    """Codex-style apply_patch / unified diff: restore placeholders on removed and context
    lines always (needed to match the file); on added lines only if the value already
    appears in the removed/context lines."""
    if not PLACEHOLDER_RE.search(patch or ""):
        return patch, 0, 0
    vault = Vault()
    lines = patch.split("\n")
    existing = []
    for ln in lines:
        if ln.startswith(("-", " ")) and not ln.startswith(("---",)):
            existing.append(restore(ln, vault)[0])
    existing_text = "\n".join(existing)
    out, changed, left = [], 0, 0
    for ln in lines:
        if ln.startswith("+") and not ln.startswith("+++"):
            new, n, lft, _ = restore(ln, vault, only_if_in=existing_text)
            left += lft
        elif ln.startswith(("-", " ")) and not ln.startswith("---"):
            new, n, _, _ = restore(ln, vault)
        else:
            new, n = ln, 0
        changed += n
        out.append(new)
    return "\n".join(out), changed, left


# --------------------------------------------------------------------------
# Risk checks for block-only agents
# --------------------------------------------------------------------------

READER_COMMANDS = {
    "cat", "head", "tail", "less", "more", "bat", "batcat", "grep", "rg", "egrep", "fgrep",
    "awk", "sed", "strings", "xxd", "od", "hexdump", "jq", "yq", "nl", "tac", "cut",
    "sort", "uniq", "diff", "type", "Get-Content", "gc", "source", ".",
}
ENV_DUMPERS = {"env", "printenv", "set", "export", "declare"}


def _scan_text(text):
    r = Redactor()
    found = r.scan(text or "")
    return len(found), sorted({f[2] for f in found})


def file_risk(path, cwd=None):
    """FileCheck for a file the model is about to see (documents included)."""
    return check_file(path, cwd)


def command_risk(cmd, cwd=None):
    """Heuristic: would running cmd print sensitive values? Returns (count, kinds, reason)."""
    if not cmd:
        return 0, [], ""
    try:
        tokens = shlex.split(cmd, posix=True)
    except ValueError:
        tokens = cmd.split()
    total, kinds, reasons = 0, set(), []
    # split on shell operators so "cd x && cat .env" works
    segments, cur = [], []
    for t in tokens:
        if t in ("&&", "||", ";", "|", "&"):
            if cur:
                segments.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        segments.append(cur)
    for seg in segments:
        prog = os.path.basename(seg[0]) if seg else ""
        if prog == "cd" and len(seg) > 1:
            target = os.path.expanduser(seg[1])
            cwd = target if os.path.isabs(target) else os.path.join(cwd or os.getcwd(), target)
            continue
        if prog in ENV_DUMPERS and len(seg) <= 2:
            n, k = _scan_text("\n".join(f"{a}={b}" for a, b in os.environ.items()))
            if n:
                total += n
                kinds.update(k)
                reasons.append(f"`{prog}` prints environment variables")
        if prog in READER_COMMANDS:
            for arg in seg[1:]:
                if arg.startswith("-"):
                    continue
                fc = file_risk(arg, cwd)
                if fc.blocked:
                    total += max(fc.count, 1)
                    kinds.update(fc.kinds)
                    reasons.append(fc.note())
    return total, sorted(kinds), "; ".join(reasons)
