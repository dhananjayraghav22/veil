#!/usr/bin/env python3
"""veil - keep secrets and personal data out of AI coding agents.

One shared core (detection rules, vault, policy) with a separate adapter per AI
agent, plus a local proxy for agents without hooks.

Usage:
  python3 veil.py doctor                       check this machine: agents found, what's installed, problems
  python3 veil.py agents                       what veil can protect in each agent
  python3 veil.py install AGENT... [--project] add hooks (AGENT: claude codex gemini copilot
                                               cursor windsurf cline, or "detected")
  python3 veil.py uninstall AGENT... [--project]
  python3 veil.py proxy [--port 8787] [-v]     run the local redacting proxy
  python3 veil.py scan [PATH ...]              find sensitive values in files and documents (or stdin)
  python3 veil.py redact                       stdin -> stdout, redacted
  python3 veil.py report [--last N]            what veil caught, for tuning
  python3 veil.py vault [list|clear]           see or wipe stored placeholders
  python3 veil.py exec -- CMD                  run CMD with placeholders filled in
  python3 veil.py hook AGENT EVENT             called by the agent (JSON on stdin)

Only the Python standard library is used (Python 3.10+).
"""

import json
import os
import re
import socket
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import adapters  # noqa: E402
from veil_core import documents, policy  # noqa: E402
from veil_core.engine import (VERSION, Redactor, Vault, active_rules, data_path,  # noqa: E402
                              ensure_config_file, find, load_config, mask,
                              read_text_file, secret_key, veil_home)

OLD_CLAUDE_EVENTS = {"session-start", "prompt", "pre-tool", "post-tool"}


# --------------------------------------------------------------------------
# hook / exec
# --------------------------------------------------------------------------


def cmd_hook(args):
    # v0.1 installs called "hook EVENT" for Claude Code
    if len(args) == 1 and args[0] in OLD_CLAUDE_EVENTS:
        args = ["claude", args[0]]
    if len(args) != 2 or args[0] not in adapters.HOOK_ADAPTERS:
        print(f"usage: veil.py hook {{{','.join(adapters.HOOK_ADAPTERS)}}} EVENT", file=sys.stderr)
        return 0  # never break the agent
    agent_name, event = args
    os.environ["VEIL_AGENT"] = agent_name
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except ValueError:
        print("veil: hook input was not JSON", file=sys.stderr)
        return 0
    try:
        res = adapters.get(agent_name).handle(event, payload if isinstance(payload, dict) else {})
    except Exception as e:  # noqa: BLE001 - never break the user's session
        print(f"veil error in {agent_name} {event} hook: {e}", file=sys.stderr)
        return 0
    if res.stdout:
        sys.stdout.write(res.stdout)
        sys.stdout.flush()
    if res.stderr:
        sys.stderr.write(res.stderr + "\n")
    return res.code


def cmd_exec(args):
    if args and args[0] == "--":
        args = args[1:]
    if not args:
        print("usage: veil.py exec -- COMMAND", file=sys.stderr)
        return 2
    policy.run_with_placeholders(" ".join(args))


# --------------------------------------------------------------------------
# install / uninstall / agents / doctor
# --------------------------------------------------------------------------


def _pick_agents(args):
    skip = {args.index("--settings") + 1} if "--settings" in args else set()
    names = [a for i, a in enumerate(args) if not a.startswith("--") and i not in skip]
    if "detected" in names or "all" in names:
        found = [a.name for a in adapters.HOOK_ADAPTERS.values() if a.detect()[0]]
        if "all" in names:
            found = list(adapters.HOOK_ADAPTERS)
        names = found
    bad = [n for n in names if n not in adapters.HOOK_ADAPTERS]
    if bad:
        print(f"unknown agent(s): {', '.join(bad)}. Choose from: {', '.join(adapters.HOOK_ADAPTERS)}, detected",
              file=sys.stderr)
        return None
    return names


def cmd_install(args):
    names = _pick_agents(args)
    if not names:
        print("Nothing to install. Run `veil.py doctor` to see which agents were found,\n"
              "then `veil.py install claude codex ...` or `veil.py install detected`.")
        return 0 if names == [] else 2
    project = "--project" in args
    settings = args[args.index("--settings") + 1] if "--settings" in args else None
    ensure_config_file()
    secret_key()
    print(f"veil {VERSION}: installing for {', '.join(names)}" + (" (this project only)" if project else ""))
    for n in names:
        try:
            adapters.get(n).install(project=project, path=settings if len(names) == 1 else None)
        except Exception as e:  # noqa: BLE001
            print(f"  {n}: failed: {e}")
    print(f"\nData and config: {veil_home()}")
    print("Restart the agents (or start a new session) for hooks to load.")
    if "codex" in names:
        print("Codex: run /hooks inside Codex and trust the veil hooks.")
    if "cline" in names:
        print("Cline: turn hooks on in Cline's settings.")
    print("The hooks point at this folder. If you move it, run install again.")
    return 0


def cmd_uninstall(args):
    names = _pick_agents(args) or []
    project = "--project" in args
    settings = args[args.index("--settings") + 1] if "--settings" in args else None
    for n in names:
        adapters.get(n).uninstall(project=project, path=settings if len(names) == 1 else None)
    print(f"Done. Your vault in {veil_home()} was left alone.")
    return 0


def _cap(v):
    return {True: "yes", False: "no"}.get(v, str(v))


def cmd_agents(_args):
    cols = ["prompts", "tool_output", "file_reads", "commands_use_placeholders", "edits_keep_secrets"]
    heads = ["Blocks secret prompts", "Redacts output", "File reads", "Placeholders in commands", "Edits keep secrets"]
    print("Agents with hooks (veil plugs in directly):\n")
    w = 26
    print(f"{'Agent':<{w}}" + "".join(f"{h:<26}" for h in heads))
    for a in adapters.HOOK_ADAPTERS.values():
        print(f"{a.title:<{w}}" + "".join(f"{_cap(a.caps[c]):<26}" for c in cols))
    print("\nNotes:")
    for a in adapters.HOOK_ADAPTERS.values():
        print(f"  {a.title}: {a.notes}")
    port = load_config().get("proxy_port", 8787)
    print("\nAgents without usable hooks: run `veil.py proxy`, then point them at it:\n")
    for title, _, _, how in adapters.PROXY_AGENTS.values():
        print(f"  {title}:\n      {how.format(port=port)}")
    return 0


def _proxy_running(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def cmd_doctor(_args):
    problems = 0
    ok = lambda m: print(f"  [ok]   {m}")  # noqa: E731

    def bad(m):
        nonlocal problems
        problems += 1
        print(f"  [fix]  {m}")

    print(f"veil {VERSION} doctor\n")
    print("Basics")
    if sys.version_info >= (3, 8):
        ok(f"Python {sys.version.split()[0]} ({sys.executable})")
    else:
        bad("Python 3.8 or newer is needed")
    home = veil_home()
    mode = os.stat(home).st_mode & 0o777
    (ok if mode & 0o077 == 0 else bad)(f"data folder {home} (permissions {oct(mode)})")
    vp = data_path("vault.json")
    if os.path.exists(vp):
        m = os.stat(vp).st_mode & 0o777
        (ok if m == 0o600 else bad)(f"vault {vp} (permissions {oct(m)}, {len(Vault().data)} placeholders)")
    else:
        ok("vault empty (created on first catch)")
    cfg = load_config()
    try:
        n = len(active_rules(cfg))
        ok(f"{n} detection rules active" + (f", disabled: {', '.join(cfg['disabled_rules'])}" if cfg.get("disabled_rules") else ""))
    except Exception as e:  # noqa: BLE001
        bad(f"config problem: {e}")
    clip = next((c for c in ("pbcopy", "wl-copy", "xclip", "clip") if shutil.which(c)), None)
    (ok if clip else bad)(f"clipboard tool: {clip}" if clip else
                          "no clipboard tool (pbcopy/wl-copy/xclip): blocked prompts will show the redacted copy instead")
    try:
        import pypdf  # noqa: F401
        has_pypdf = True
    except ImportError:
        has_pypdf = False
    if shutil.which("pdftotext") or has_pypdf:
        ok("PDF text extraction: " + ("pdftotext" if shutil.which("pdftotext") else "pypdf"))
    else:
        bad("PDF text extraction: built-in only (misses PDFs with embedded/CID fonts, common in "
            "Word exports). Install poppler (brew install poppler) or `pip install pypdf`")
    if not shutil.which("bash"):
        bad("bash not found: placeholder commands will use /bin/sh")

    print("\nAgents")
    for a in adapters.HOOK_ADAPTERS.values():
        found, where = a.detect()
        inst = a.is_installed(False) or a.is_installed(True)
        if found and inst:
            ok(f"{a.title}: found ({where}), veil installed [{a.mode} protection]")
        elif found:
            bad(f"{a.title}: found ({where}) but not protected -> veil.py install {a.name}")
        elif inst:
            ok(f"{a.title}: not found, but veil hooks are present")
        else:
            print(f"  [ - ]  {a.title}: not found")
    port = cfg.get("proxy_port", 8787)
    proxy_needed = []
    for key, (title, bins, dirs, _) in adapters.PROXY_AGENTS.items():
        if key.endswith("-proxy"):
            continue
        if any(shutil.which(b) for b in bins) or any(os.path.isdir(os.path.expanduser(d)) for d in dirs):
            proxy_needed.append(title)
    if proxy_needed:
        running = _proxy_running(port)
        (ok if running else bad)(
            f"found {', '.join(proxy_needed)} (no hooks): proxy " +
            ("running on port %d" % port if running else
             f"not running -> veil.py proxy, then see `veil.py agents` for setup"))
    print(f"\n{problems} thing(s) to fix." if problems else "\nAll good.")
    return 0


# --------------------------------------------------------------------------
# scan / redact / report / vault
# --------------------------------------------------------------------------


def _iter_files(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in (".git", "node_modules", ".venv", "venv", "__pycache__")]
                for name in files:
                    yield os.path.join(root, name)
        else:
            yield p


def cmd_scan(args):
    cfg = load_config()
    rules = active_rules(cfg)
    allow = [re.compile(p) for p in cfg.get("allow_patterns") or []]
    total, counts = 0, {}

    def handle(name, text):
        nonlocal total
        for s, e, rid, value in find(text, rules, allow):
            total += 1
            counts[rid] = counts.get(rid, 0) + 1
            print(f"{name}:{text.count(chr(10), 0, s) + 1}  {rid:<24} {mask(value)}")

    if not args:
        handle("<stdin>", sys.stdin.read())
    else:
        for path in _iter_files(args):
            if documents.is_document_path(path):
                ex = documents.extract_path(path)
                if ex.ok:
                    handle(f"{path} [{ex.kind}]", ex.text)
                else:
                    print(f"{path}  (not checked: {ex.error})")
                continue
            text = read_text_file(path)
            if text is not None:
                handle(path, text)
    print(f"\n{total} finding(s)" + (": " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) if counts else ""))
    return 1 if total else 0


def cmd_redact(_args):
    r = Redactor()
    text, _ = r.redact_text(sys.stdin.read(), "cli")
    r.finish()
    sys.stdout.write(text)
    return 0


def cmd_report(args):
    n = int(args[args.index("--last") + 1]) if "--last" in args else 20
    p = data_path("events.jsonl")
    if not os.path.exists(p):
        print("Nothing caught yet.")
        return 0
    events = []
    with open(p) as f:
        for line in f:
            try:
                events.append(json.loads(line))
            except ValueError:
                pass
    groups = {"rule": {}, "agent": {}, "source": {}}
    for ev in events:
        for g in groups:
            k = ev.get(g) or "-"
            groups[g][k] = groups[g].get(k, 0) + 1
    print(f"{len(events)} value(s) caught")
    for g, title in (("rule", "By rule"), ("agent", "By agent"), ("source", "By where it was found")):
        print(f"\n{title}:")
        for k, v in sorted(groups[g].items(), key=lambda kv: -kv[1]):
            print(f"  {k:<26} {v}")
    print(f"\nLast {min(n, len(events))} (check these for false positives):")
    for ev in events[-n:]:
        print(f"  {ev['ts']}  {(ev.get('agent') or '-'):<9} {ev['source']:<14} {ev['rule']:<20} ...{ev['context']}...")
    print("\nTo silence a false positive, add a rule id to disabled_rules or a regex to "
          f"allow_patterns in {data_path('config.json')}")
    return 0


def cmd_vault(args):
    sub = args[0] if args else "list"
    v = Vault()
    if sub == "list":
        for ph, value in sorted(v.data.items()):
            print(f"{ph:<48} {mask(value)}")
        print(f"\n{len(v.data)} placeholder(s) in {v.path}")
    elif sub == "clear":
        if os.path.exists(v.path):
            os.remove(v.path)
        print("Vault cleared. Old placeholders will no longer resolve.")
    else:
        print("usage: veil.py vault [list|clear]", file=sys.stderr)
        return 2
    return 0


def cmd_proxy(args):
    import proxy
    port = int(args[args.index("--port") + 1]) if "--port" in args else load_config().get("proxy_port", proxy.DEFAULT_PORT)
    proxy.serve(port=port, verbose="-v" in args)
    return 0


COMMANDS = {
    "hook": cmd_hook, "exec": cmd_exec, "install": cmd_install, "uninstall": cmd_uninstall,
    "agents": cmd_agents, "doctor": cmd_doctor, "scan": cmd_scan, "redact": cmd_redact,
    "report": cmd_report, "vault": cmd_vault, "proxy": cmd_proxy,
}


def main(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    if argv[0] in ("-v", "--version"):
        print(VERSION)
        return 0
    fn = COMMANDS.get(argv[0])
    if not fn:
        print(f"unknown command {argv[0]!r}\n{__doc__}", file=sys.stderr)
        return 2
    return fn(argv[1:]) or 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
