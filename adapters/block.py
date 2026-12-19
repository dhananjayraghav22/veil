"""Adapters for agents whose hooks can only allow or block.

Cursor (Grok Build), Windsurf / Devin Desktop, and Cline. These agents don't let a
hook change what the model sees, so veil stops the action instead: prompts with
secrets, reads of files that contain secrets, and commands that would print them.
For full redaction with these agents, also route them through `veil.py proxy`
where they allow a custom API base URL.
"""

import json
import os
import stat

from veil_core import policy
from veil_core.engine import load_config
from veil_core.policy import BLOCKED_READ_NOTE

from .base import (BLOCK_MODE_CONTEXT, HOME, Adapter, Result, info, load_json,
                   strip_veil_entries, write_json)


def _risk_note(n, kinds, reason=""):
    msg = BLOCKED_READ_NOTE.format(n=n, kinds=", ".join(kinds) or "unreadable document")
    return f"{msg} ({reason})" if reason else msg


def _file_note(fc):
    return _risk_note(fc.count, fc.kinds, fc.note())


def _reads_enabled():
    return bool(load_config().get("block_risky_reads", True))


class FlatHooksAdapter(Adapter):
    """Agents using {"hooks": {event: [handler, ...]}} with no matcher groups."""

    user_path = ""
    project_path = ""
    events = []          # list of (agent_event, veil_event)
    version_key = False

    def config_path(self, project=False):
        return os.path.join(os.getcwd(), self.project_path) if project else os.path.expanduser(self.user_path)

    def handler(self, veil_event):
        return {"command": self.hook_cmd(veil_event)}

    def install(self, project=False, path=None):
        path = path or self.config_path(project)
        data = load_json(path)
        if self.version_key:
            data.setdefault("version", 1)
        hooks = data.setdefault("hooks", {})
        strip_veil_entries(hooks)
        for agent_event, veil_event in self.events:
            hooks.setdefault(agent_event, []).append(self.handler(veil_event))
        write_json(path, data)
        info(f"  {self.title}: hooks added to {path}")
        return path

    def uninstall(self, project=False, path=None):
        path = path or self.config_path(project)
        if not os.path.exists(path):
            return None
        data = load_json(path)
        if "hooks" in data:
            strip_veil_entries(data["hooks"])
        write_json(path, data)
        info(f"  {self.title}: hooks removed from {path}")
        return path


# ==========================================================================
# Cursor (now part of SpaceX / Grok Build; config paths unchanged)
# ==========================================================================


class Cursor(FlatHooksAdapter):
    name = "cursor"
    title = "Cursor"
    mode = "block"
    caps = {"prompts": True, "tool_output": "MCP only", "file_reads": "blocks",
            "commands_use_placeholders": "partial", "edits_keep_secrets": False}
    binaries = ("cursor", "cursor-agent")
    config_dirs = ("~/.cursor",)
    user_path = "~/.cursor/hooks.json"
    project_path = ".cursor/hooks.json"
    version_key = True
    events = [
        ("sessionStart", "session-start"),
        ("beforeSubmitPrompt", "prompt"),
        ("beforeReadFile", "read-file"),
        ("beforeShellExecution", "shell"),
        ("preToolUse", "pre-tool"),
        ("postToolUse", "post-tool"),
    ]
    notes = ("Cursor hooks can't change shell or file output (only MCP results), so veil "
             "blocks file reads and commands that would expose secrets. The Cursor CLI "
             "(cursor-agent) only fires shell hooks.")

    def handle(self, event, p):
        if event == "session-start":
            return Result.json({"additional_context": BLOCK_MODE_CONTEXT})
        if event == "prompt":
            atts = [a.get("file_path") for a in (p.get("attachments") or []) if isinstance(a, dict)]
            roots = p.get("workspace_roots") or [None]
            r = policy.check_prompt(p.get("prompt") or "", cwd=roots[0], attachments=atts)
            return Result.json({"continue": False, "user_message": r.message()}) if r.blocked \
                else Result.json({"continue": True})
        if event == "read-file":
            if not _reads_enabled():
                return Result.json({"permission": "allow"})
            content = p.get("content")
            fc = policy.check_file(p.get("file_path"), content=content if isinstance(content, str) else None)
            if fc.blocked:
                return Result.json({"permission": "deny", "user_message": _file_note(fc)})
            return Result.json({"permission": "allow"})
        if event == "shell":
            if not _reads_enabled():
                return Result.json({"permission": "allow"})
            n, kinds, reason = policy.command_risk(p.get("command", ""), p.get("cwd"))
            if n:
                note = _risk_note(n, kinds, reason)
                return Result.json({"permission": "deny", "user_message": note, "agent_message": note})
            return Result.json({"permission": "allow"})
        if event == "pre-tool":
            inp = p.get("tool_input")
            if isinstance(inp, str):
                try:
                    inp = json.loads(inp)
                except ValueError:
                    return Result.json({"permission": "allow"})
            if isinstance(inp, dict) and isinstance(inp.get("command"), str):
                new, _, _ = policy.wrap_command(inp["command"])
                if new:
                    return Result.json({"permission": "allow", "updated_input": dict(inp, command=new)})
            return Result.json({"permission": "allow"})
        if event == "post-tool":
            tool = p.get("tool_name", "")
            raw = p.get("tool_output")
            try:
                obj = json.loads(raw) if isinstance(raw, str) else raw
            except ValueError:
                obj = raw
            new, n = policy.redact_output(obj, tool)
            if not n:
                return Result.json({})
            if tool.lower().startswith("mcp") or "mcp" in tool.lower():
                return Result.json({"updated_mcp_tool_output": new})
            return Result.json({"additional_context": (
                f"Warning from veil: the previous tool output contained {n} sensitive value(s). "
                "Do not repeat, store or send them anywhere.")})
        return Result()


# ==========================================================================
# Windsurf / Devin Desktop (Cascade hooks)
# ==========================================================================


class Windsurf(FlatHooksAdapter):
    name = "windsurf"
    title = "Windsurf / Devin Desktop"
    mode = "block"
    caps = {"prompts": True, "tool_output": False, "file_reads": "blocks",
            "commands_use_placeholders": False, "edits_keep_secrets": False}
    binaries = ("windsurf",)
    config_dirs = ("~/.codeium/windsurf",)
    user_path = "~/.codeium/windsurf/hooks.json"
    project_path = ".devin/hooks.json"
    events = [
        ("pre_user_prompt", "prompt"),
        ("pre_read_code", "read-file"),
        ("pre_run_command", "shell"),
    ]
    notes = ("Cascade hooks can only block (exit code 2), so veil blocks prompts, file "
             "reads and commands that would expose secrets. Directory reads aren't scanned.")

    def handler(self, veil_event):
        return {"command": self.hook_cmd(veil_event), "show_output": True}

    def handle(self, event, p):
        info_ = p.get("tool_info") or {}
        if event == "prompt":
            r = policy.check_prompt(info_.get("user_prompt") or "", cwd=os.getcwd())
            return Result(None, 2, r.message()) if r.blocked else Result()
        if not _reads_enabled():
            return Result()
        if event == "read-file":
            fc = policy.file_risk(info_.get("file_path"))
            return Result(None, 2, _file_note(fc)) if fc.blocked else Result()
        if event == "shell":
            n, kinds, reason = policy.command_risk(info_.get("command_line", ""), info_.get("cwd"))
            return Result(None, 2, _risk_note(n, kinds, reason)) if n else Result()
        return Result()


# ==========================================================================
# Cline (VS Code extension) - one executable file per hook type
# ==========================================================================


class Cline(Adapter):
    name = "cline"
    title = "Cline"
    mode = "block"
    caps = {"prompts": True, "tool_output": False, "file_reads": "blocks",
            "commands_use_placeholders": False, "edits_keep_secrets": False}
    binaries = ()
    config_dirs = ("~/Documents/Cline",)
    hook_names = [("TaskStart", "session-start"), ("UserPromptSubmit", "prompt"),
                  ("PreToolUse", "pre-tool")]
    notes = ("Cline hooks run on macOS/Linux only and must be switched on in Cline's "
             "settings. Cline also supports a custom API base URL, so pair it with "
             "`veil.py proxy` for full redaction.")

    def config_path(self, project=False):
        return os.path.join(os.getcwd(), ".clinerules", "hooks") if project \
            else os.path.join(HOME, "Documents", "Cline", "Hooks")

    def is_installed(self, project=False):
        d = self.config_path(project)
        f = os.path.join(d, "PreToolUse")
        try:
            with open(f) as fh:
                return "veil.py" in fh.read()
        except OSError:
            return False

    def install(self, project=False, path=None):
        d = path or self.config_path(project)
        os.makedirs(d, exist_ok=True)
        for hook, ev in self.hook_names:
            f = os.path.join(d, hook)
            if os.path.exists(f):
                with open(f) as fh:
                    if "veil.py" not in fh.read():
                        info(f"  {self.title}: {f} already exists and isn't veil's; skipped. "
                             "Merge it by hand.")
                        continue
            with open(f, "w") as fh:
                fh.write(f"#!/bin/sh\n# installed by veil\nexec {self.hook_cmd(ev)}\n")
            os.chmod(f, os.stat(f).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        info(f"  {self.title}: hook scripts written to {d}. Turn hooks on in Cline's settings.")
        return d

    def uninstall(self, project=False, path=None):
        d = path or self.config_path(project)
        for hook, _ in self.hook_names:
            f = os.path.join(d, hook)
            try:
                with open(f) as fh:
                    if "veil.py" in fh.read():
                        os.remove(f)
            except OSError:
                pass
        info(f"  {self.title}: hook scripts removed from {d}")
        return d

    @staticmethod
    def _find_prompt(p):
        for key in ("userPromptSubmit", "user_prompt_submit"):
            if isinstance(p.get(key), dict):
                for k in ("prompt", "message", "text"):
                    if isinstance(p[key].get(k), str):
                        return p[key][k]
        return p.get("prompt") if isinstance(p.get("prompt"), str) else ""

    def handle(self, event, p):
        if event == "session-start":
            return Result.json({"cancel": False, "contextModification": BLOCK_MODE_CONTEXT})
        if event == "prompt":
            r = policy.check_prompt(self._find_prompt(p), cwd=(p.get("workspaceRoots") or [None])[0])
            return Result.json({"cancel": True, "errorMessage": r.message()}) if r.blocked \
                else Result.json({"cancel": False})
        if event == "pre-tool":
            if not _reads_enabled():
                return Result.json({"cancel": False})
            pre = p.get("preToolUse") or {}
            tool = pre.get("toolName") or pre.get("tool") or ""
            params = pre.get("parameters") or {}
            if tool in ("read_file", "list_code_definition_names", "search_files"):
                fc = policy.file_risk(params.get("path"), (p.get("workspaceRoots") or [None])[0])
                if fc.blocked:
                    return Result.json({"cancel": True, "errorMessage": _file_note(fc)})
            if tool == "execute_command":
                n, kinds, reason = policy.command_risk(params.get("command", ""), (p.get("workspaceRoots") or [None])[0])
                if n:
                    return Result.json({"cancel": True, "errorMessage": _risk_note(n, kinds, reason)})
            return Result.json({"cancel": False})
        return Result()
