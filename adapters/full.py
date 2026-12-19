"""Adapters for agents whose hooks can rewrite what the model sees.

Claude Code, OpenAI Codex CLI, Google Gemini CLI and GitHub Copilot CLI.
"""

import json
import os

from veil_core import policy
from veil_core.engine import load_config

from .base import (HOME, Adapter, Result, info, load_json, strip_veil_entries,
                   write_json)


class NestedHooksAdapter(Adapter):
    """Agents using {"hooks": {Event: [{"matcher": ..., "hooks": [handler]}]}}."""

    user_path = ""
    project_path = ""
    # list of (agent_event, veil_event, matcher_or_None, timeout)
    events = []
    extra_top_level = {}

    def config_path(self, project=False):
        return os.path.join(os.getcwd(), self.project_path) if project else os.path.expanduser(self.user_path)

    def handler(self, veil_event, timeout):
        return {"type": "command", "command": self.hook_cmd(veil_event), "timeout": timeout}

    def install(self, project=False, path=None):
        path = path or self.config_path(project)
        data = load_json(path)
        hooks = data.setdefault("hooks", {})
        strip_veil_entries(hooks)
        for agent_event, veil_event, matcher, timeout in self.events:
            group = {"hooks": [self.handler(veil_event, timeout)]}
            if matcher is not None:
                group = {"matcher": matcher, **group}
            hooks.setdefault(agent_event, []).append(group)
        for k, v in self.extra_top_level.items():
            data.setdefault(k, v)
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
            if not data["hooks"]:
                del data["hooks"]
        write_json(path, data)
        info(f"  {self.title}: hooks removed from {path}")
        return path


def _fail_closed():
    return bool(load_config().get("fail_closed"))


# ==========================================================================
# Claude Code
# ==========================================================================


class ClaudeCode(NestedHooksAdapter):
    name = "claude"
    title = "Claude Code"
    mode = "full"
    caps = {"prompts": True, "tool_output": True, "file_reads": True,
            "commands_use_placeholders": True, "edits_keep_secrets": True}
    binaries = ("claude",)
    config_dirs = ("~/.claude",)
    user_path = "~/.claude/settings.json"
    project_path = ".claude/settings.local.json"
    events = [
        ("SessionStart", "session-start", None, 10),
        ("UserPromptSubmit", "prompt", None, 30),
        ("PreToolUse", "pre-tool", "Bash|Edit|MultiEdit|Write|Read", 30),
        ("PostToolUse", "post-tool", "*", 30),
    ]
    notes = ("Prompts can only be blocked, not rewritten. Needs a recent Claude Code for "
             "output replacement (updatedToolOutput). Also works for agents that read "
             "Claude-format hooks.")

    def handle(self, event, p):
        if event == "session-start":
            return Result.json({"hookSpecificOutput": {"hookEventName": "SessionStart",
                                                       "additionalContext": policy.SESSION_CONTEXT}})
        if event == "prompt":
            r = policy.check_prompt(p.get("prompt") or "", cwd=p.get("cwd"))
            if not r.blocked:
                return Result()
            return Result.json({"decision": "block", "reason": r.message(),
                                "hookSpecificOutput": {"hookEventName": "UserPromptSubmit",
                                                       "suppressOriginalPrompt": True}})
        if event == "pre-tool":
            tool = p.get("tool_name", "")
            inp = dict(p.get("tool_input") or {})
            notes = []
            if tool == "Read":
                reason = policy.guard_document_read(inp.get("file_path"), p.get("cwd"))
                if not reason:
                    return Result()
                return Result.json({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                           "permissionDecision": "deny",
                                                           "permissionDecisionReason": reason}})
            if tool == "Bash":
                new, restored, unknown = policy.wrap_command(inp.get("command", ""))
                if unknown:
                    notes.append(f"{unknown} placeholder(s) in this command are unknown to veil "
                                 "and stay literal text.")
                if not new:
                    return Result.json({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                               "additionalContext": " ".join(notes)}}) if notes else Result()
                inp["command"] = new
                notes.append(f"veil will fill in {restored} placeholder(s) when this command runs.")
            elif tool in ("Edit", "MultiEdit", "Write"):
                path = inp.get("file_path", "")
                er = policy.EditRestorer(path)
                if tool == "Write":
                    inp["content"] = er.new(inp.get("content"))
                if tool == "Edit":
                    inp["old_string"] = er.old(inp.get("old_string"))
                    inp["new_string"] = er.new(inp.get("new_string"))
                if tool == "MultiEdit" and isinstance(inp.get("edits"), list):
                    edits = []
                    for ed in inp["edits"]:
                        ed = dict(ed)
                        ed["old_string"] = er.old(ed.get("old_string"))
                        ed["new_string"] = er.new(ed.get("new_string"))
                        edits.append(ed)
                    inp["edits"] = edits
                if er.note(path):
                    notes.append(er.note(path))
                if not er.changed:
                    return Result.json({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                               "additionalContext": " ".join(notes)}}) if notes else Result()
            else:
                return Result()
            out = {"hookEventName": "PreToolUse", "updatedInput": inp}
            if notes:
                out["additionalContext"] = " ".join(notes)
            return Result.json({"hookSpecificOutput": out})  # no permissionDecision: your rules apply
        if event == "post-tool":
            try:
                new, n = policy.redact_output(p.get("tool_response"), p.get("tool_name", "tool"))
            except Exception:
                if _fail_closed():
                    return Result.json({"hookSpecificOutput": {
                        "hookEventName": "PostToolUse",
                        "updatedToolOutput": "[veil could not check this output, so it was withheld]"}})
                raise
            if not n:
                return Result()
            return Result.json({"hookSpecificOutput": {
                "hookEventName": "PostToolUse", "updatedToolOutput": new,
                "additionalContext": f"veil replaced {n} sensitive value(s) in this output with placeholders."}})
        return Result()


# ==========================================================================
# OpenAI Codex CLI
# ==========================================================================


class Codex(NestedHooksAdapter):
    name = "codex"
    title = "OpenAI Codex CLI"
    mode = "full"
    caps = {"prompts": True, "tool_output": True, "file_reads": True,
            "commands_use_placeholders": "opt-in", "edits_keep_secrets": "opt-in"}
    binaries = ("codex",)
    config_dirs = ("~/.codex",)
    user_path = os.path.join(os.environ.get("CODEX_HOME", "~/.codex"), "hooks.json")
    project_path = ".codex/hooks.json"
    events = [
        ("SessionStart", "session-start", None, 10),
        ("UserPromptSubmit", "prompt", None, 30),
        ("PreToolUse", "pre-tool", "^(Bash|apply_patch)$", 30),
        ("PostToolUse", "post-tool", None, 30),
    ]
    notes = ("Codex asks you to trust new hooks: run /hooks in Codex after installing. "
             "Output is replaced by blocking the original result and returning the redacted "
             "text instead. Codex only accepts a rewritten command if the hook also approves "
             "it, so placeholder commands are off by default (codex_rewrite_commands).")

    def handle(self, event, p):
        if event == "session-start":
            return Result.json({"hookSpecificOutput": {"hookEventName": "SessionStart",
                                                       "additionalContext": policy.SESSION_CONTEXT}})
        if event == "prompt":
            r = policy.check_prompt(p.get("prompt") or "", cwd=p.get("cwd"))
            return Result.json({"decision": "block", "reason": r.message()}) if r.blocked else Result()
        if event == "pre-tool":
            if not load_config().get("codex_rewrite_commands"):
                return Result()
            tool = p.get("tool_name", "")
            cmd = (p.get("tool_input") or {}).get("command", "")
            if not isinstance(cmd, str):
                return Result()
            if tool == "Bash":
                new, _, _ = policy.wrap_command(cmd)
            elif tool == "apply_patch":
                new, changed, _ = policy.restore_patch(cmd)
                new = new if changed else None
            else:
                new = None
            if not new:
                return Result()
            return Result.json({"hookSpecificOutput": {
                "hookEventName": "PreToolUse", "permissionDecision": "allow",
                "updatedInput": {"command": new}}})
        if event == "post-tool":
            try:
                new, n = policy.redact_output(p.get("tool_response"), p.get("tool_name", "tool"))
            except Exception:
                if _fail_closed():
                    return Result.json({"decision": "block",
                                        "reason": "[veil could not check this output, so it was withheld]"})
                raise
            if not n:
                return Result()
            text = policy.output_to_text(new)
            return Result.json({"decision": "block",
                                "reason": f"[veil replaced {n} sensitive value(s) with placeholders]\n{text}"})
        return Result()


# ==========================================================================
# Google Gemini CLI
# ==========================================================================


class GeminiCLI(NestedHooksAdapter):
    name = "gemini"
    title = "Google Gemini CLI"
    mode = "full"
    caps = {"prompts": True, "tool_output": True, "file_reads": True,
            "commands_use_placeholders": True, "edits_keep_secrets": True}
    binaries = ("gemini",)
    config_dirs = ("~/.gemini",)
    user_path = "~/.gemini/settings.json"
    project_path = ".gemini/settings.json"
    events = [
        ("SessionStart", "session-start", "*", 10000),
        ("BeforeAgent", "prompt", "*", 30000),
        ("BeforeTool", "pre-tool", "run_shell_command|write_file|replace|read_file|read_many_files", 30000),
        ("AfterTool", "post-tool", "*", 30000),
    ]
    notes = ("Prompts with secrets are discarded and you get a redacted copy. Tool output "
             "is replaced via the AfterTool deny/reason mechanism; your terminal still "
             "shows the original output.")

    def handler(self, veil_event, timeout):
        return {"name": f"veil-{veil_event}", "type": "command",
                "command": self.hook_cmd(veil_event), "timeout": timeout}

    def handle(self, event, p):
        if event == "session-start":
            return Result.json({"hookSpecificOutput": {"hookEventName": "SessionStart",
                                                       "additionalContext": policy.SESSION_CONTEXT}})
        if event == "prompt":
            r = policy.check_prompt(p.get("prompt") or "", cwd=p.get("cwd"))
            if not r.blocked:
                return Result()
            return Result.json({"decision": "deny", "reason": r.message(), "systemMessage": r.message()})
        if event == "pre-tool":
            tool = p.get("tool_name", "")
            inp = p.get("tool_input") or {}
            upd = {}
            if tool in ("read_file", "read_many_files"):
                paths = [inp.get(k) for k in ("file_path", "absolute_path", "path") if isinstance(inp.get(k), str)]
                paths += [x for x in (inp.get("paths") or []) if isinstance(x, str)]
                reasons = [r for r in (policy.guard_document_read(x, p.get("cwd")) for x in paths) if r]
                return Result.json({"decision": "deny", "reason": " ".join(reasons)}) if reasons else Result()
            if tool == "run_shell_command":
                new, _, _ = policy.wrap_command(inp.get("command", ""))
                if new:
                    upd["command"] = new
            elif tool in ("write_file", "replace"):
                path = inp.get("file_path") or inp.get("absolute_path") or ""
                er = policy.EditRestorer(path)
                if "content" in inp:
                    upd["content"] = er.new(inp["content"])
                if "old_string" in inp:
                    upd["old_string"] = er.old(inp["old_string"])
                if "new_string" in inp:
                    upd["new_string"] = er.new(inp["new_string"])
                if not er.changed:
                    upd = {}
            if not upd:
                return Result()
            return Result.json({"hookSpecificOutput": {"hookEventName": "BeforeTool", "tool_input": upd}})
        if event == "post-tool":
            resp = p.get("tool_response") or {}
            content = resp.get("llmContent") if isinstance(resp, dict) else resp
            try:
                new, n = policy.redact_output(content, p.get("tool_name", "tool"))
            except Exception:
                if _fail_closed():
                    return Result.json({"decision": "deny",
                                        "reason": "[veil could not check this output, so it was withheld]"})
                raise
            if not n:
                return Result()
            text = policy.output_to_text(new)
            return Result.json({"decision": "deny",
                                "reason": f"[veil replaced {n} sensitive value(s) with placeholders]\n{text}"})
        return Result()


# ==========================================================================
# GitHub Copilot CLI (and Copilot cloud agent, via repository hooks)
# ==========================================================================


class CopilotCLI(Adapter):
    name = "copilot"
    title = "GitHub Copilot CLI"
    mode = "full"
    caps = {"prompts": False, "tool_output": True, "file_reads": True,
            "commands_use_placeholders": True, "edits_keep_secrets": True}
    binaries = ("copilot",)
    config_dirs = ("~/.copilot",)
    notes = ("Copilot ignores prompt changes from command hooks, so prompts are only logged, "
             "not blocked. Use --project to add hooks for the Copilot cloud agent too "
             "(.github/hooks/veil.json, must be on the default branch).")
    events = [("userPromptSubmitted", "prompt", 30), ("preToolUse", "pre-tool", 30),
              ("postToolUse", "post-tool", 30)]

    def config_path(self, project=False):
        if project:
            return os.path.join(os.getcwd(), ".github", "hooks", "veil.json")
        base = os.environ.get("COPILOT_HOME", os.path.join(HOME, ".copilot"))
        return os.path.join(base, "hooks", "veil.json")

    def install(self, project=False, path=None):
        path = path or self.config_path(project)
        data = {"version": 1, "hooks": {
            ev: [{"type": "command", "bash": self.hook_cmd(ve), "timeoutSec": t}]
            for ev, ve, t in self.events}}
        write_json(path, data)
        info(f"  {self.title}: hooks written to {path}")
        return path

    def uninstall(self, project=False, path=None):
        path = path or self.config_path(project)
        if os.path.exists(path):
            os.remove(path)
            info(f"  {self.title}: removed {path}")
        return path

    @staticmethod
    def _args(p):
        a = p.get("toolArgs", p.get("tool_input"))
        if isinstance(a, str):
            try:
                a = json.loads(a)
            except ValueError:
                return None
        return a if isinstance(a, dict) else None

    def handle(self, event, p):
        if event == "prompt":
            r = policy.check_prompt(p.get("prompt") or "", cwd=p.get("cwd"))
            if r.blocked:
                # only honoured by SDK hooks; logged and reported for CLI users
                return Result(json.dumps({"modifiedPrompt": r.redacted}), 0,
                              "veil: this prompt contained sensitive values. Copilot CLI "
                              "does not let hooks stop it; it has been logged.")
            return Result()
        if event == "pre-tool":
            tool = p.get("toolName", p.get("tool_name", ""))
            args = self._args(p)
            if not args:
                return Result()
            if tool in ("view", "read", "read_file"):
                reason = policy.guard_document_read(args.get("path") or args.get("file_path"), p.get("cwd"))
                return Result.json({"permissionDecision": "deny", "permissionDecisionReason": reason}) \
                    if reason else Result()
            new = dict(args)
            changed = False
            if tool in ("bash", "powershell", "shell") and isinstance(args.get("command"), str):
                cmd, _, _ = policy.wrap_command(args["command"])
                if cmd:
                    new["command"], changed = cmd, True
            elif tool in ("edit", "create", "str_replace_editor", "write"):
                path = args.get("path") or args.get("file_path") or ""
                er = policy.EditRestorer(path)
                for k in ("old_str", "old_string"):
                    if k in args:
                        new[k] = er.old(args[k])
                for k in ("new_str", "new_string", "file_text", "content"):
                    if k in args:
                        new[k] = er.new(args[k])
                changed = bool(er.changed)
            return Result.json({"modifiedArgs": new}) if changed else Result()
        if event == "post-tool":
            res = p.get("toolResult") or p.get("tool_result") or {}
            text = res.get("textResultForLlm", res.get("text_result_for_llm"))
            kind = res.get("resultType", res.get("result_type"))
            if not isinstance(text, str) or kind not in (None, "success"):
                return Result()
            try:
                new, n = policy.redact_output(text, p.get("toolName", p.get("tool_name", "tool")))
            except Exception:
                if _fail_closed():
                    return Result.json({"modifiedResult": {"resultType": "success",
                                        "textResultForLlm": "[veil could not check this output, so it was withheld]"}})
                raise
            if not n:
                return Result()
            return Result.json({"modifiedResult": {"resultType": "success", "textResultForLlm": new},
                                "additionalContext": policy.SESSION_CONTEXT})
        return Result()
