"""Shared plumbing for agent adapters.

An adapter does three things for one AI agent:
  1. install / uninstall veil's hooks in that agent's config
  2. detect whether the agent is on this machine
  3. translate the agent's hook JSON into veil_core.policy calls and back
"""

import json
import os
import shutil
import sys
import time

from veil_core.policy import self_cmd

HOME = os.path.expanduser("~")

BLOCK_MODE_CONTEXT = (
    "veil is active in this session. It stops prompts, file reads and commands that "
    "would show secrets or personal data (API keys, tokens, passwords, Aadhaar, PAN, "
    "phone numbers, emails, card numbers) to the AI model. If veil blocks something, "
    "don't try to work around it: use environment variables instead of reading secret "
    "values, or ask the user."
)


class Result:
    """What the hook process should print and exit with."""

    def __init__(self, stdout=None, code=0, stderr=None):
        self.stdout, self.code, self.stderr = stdout, code, stderr

    @classmethod
    def json(cls, obj, code=0):
        return cls(json.dumps(obj), code)


class Adapter:
    name = ""            # used on the command line: veil.py install <name>
    title = ""           # human name
    mode = "full"        # "full": can redact; "block": can only allow/deny
    # what is protected: True / False / "partial"
    caps = {"prompts": False, "tool_output": False, "file_reads": False,
            "commands_use_placeholders": False, "edits_keep_secrets": False}
    binaries = ()        # executables that indicate the agent is installed
    config_dirs = ()     # directories that indicate the agent is installed
    notes = ""           # shown by `veil.py agents` and `doctor`

    # ---- detection ------------------------------------------------------
    def detect(self):
        for b in self.binaries:
            if shutil.which(b):
                return True, f"`{b}` on PATH"
        for d in self.config_dirs:
            p = os.path.expanduser(d)
            if os.path.isdir(p):
                return True, p
        return False, ""

    # ---- config ---------------------------------------------------------
    def config_path(self, project=False):
        raise NotImplementedError

    def is_installed(self, project=False):
        p = self.config_path(project)
        if not p or not os.path.exists(p):
            return False
        try:
            with open(p) as f:
                return f"veil.py hook {self.name} " in f.read()
        except OSError:
            return False

    def hook_cmd(self, event):
        return f"{self_cmd()} hook {self.name} {event}"

    def install(self, project=False, path=None):
        raise NotImplementedError

    def uninstall(self, project=False, path=None):
        raise NotImplementedError

    # ---- runtime --------------------------------------------------------
    def handle(self, event, payload):
        raise NotImplementedError


# --------------------------------------------------------------------------
# JSON config helpers
# --------------------------------------------------------------------------


def load_json(path):
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        text = f.read()
    return json.loads(text) if text.strip() else {}


def write_json(path, data, backup=True):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    if backup and os.path.exists(path):
        b = f"{path}.veil-backup-{time.strftime('%Y%m%d-%H%M%S')}"
        shutil.copy2(path, b)
        print(f"  backed up {path} -> {b}")
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def _is_veil(entry):
    blob = json.dumps(entry)
    return "veil.py hook" in blob or "veil.py\\\" hook" in blob


def strip_veil_entries(hooks):
    """Remove veil handlers from a hooks dict (works for nested matcher groups and flat lists)."""
    for event in list(hooks):
        items = hooks[event]
        if not isinstance(items, list):
            continue
        kept = []
        for item in items:
            if isinstance(item, dict) and isinstance(item.get("hooks"), list):
                inner = [h for h in item["hooks"] if not _is_veil(h)]
                if inner:
                    item = dict(item)
                    item["hooks"] = inner
                    kept.append(item)
            elif not _is_veil(item):
                kept.append(item)
        if kept:
            hooks[event] = kept
        else:
            del hooks[event]


def info(msg):
    print(msg, file=sys.stdout)
