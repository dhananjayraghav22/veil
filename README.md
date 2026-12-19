# veil

[![CI](https://github.com/dhananjayraghav22/veil/actions/workflows/ci.yml/badge.svg)](https://github.com/dhananjayraghav22/veil/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)

**Keep secrets and customer personal data out of AI coding agents.**

veil sits between you and your AI agent (Claude Code, Codex, Gemini CLI, Copilot, Cursor,
Windsurf, Cline, or anything that talks to an LLM API) and makes sure API keys, tokens, passwords
and personal data never reach the model. It checks:

- what you **type or paste** into a prompt
- files and command output the **agent reads** while it works
- **documents you attach**: PDF, Word, Excel, PowerPoint, OpenDocument, RTF, CSV

Sensitive values are replaced with placeholders like `VEIL_GITHUB_TOKEN_413c2dcc`. Where the agent
allows it, placeholders are **reversible**: when the agent uses one in a command, veil fills in the
real value on your machine as the command runs and redacts the output again on the way back. The
model can do its job without ever seeing the secret.

Everything runs locally. veil has no server, no account and no telemetry, and it uses only the
Python standard library.

---

## Contents

- [Why](#why)
- [What it looks like](#what-it-looks-like)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Supported agents](#supported-agents)
- [What counts as sensitive](#what-counts-as-sensitive)
- [Documents and attachments](#documents-and-attachments)
- [The proxy](#the-proxy)
- [Command reference](#command-reference)
- [Configuration](#configuration)
- [Files veil keeps](#files-veil-keeps)
- [Security model and limits](#security-model-and-limits)
- [Testing veil on your own setup](#testing-veil-on-your-own-setup)
- [Troubleshooting](#troubleshooting)
- [Architecture](#architecture)
- [Contributing](#contributing)
- [Roadmap](#roadmap)
- [License](#license)

---

## Why

AI coding agents read your `.env` files, run `curl` with your tokens, open customer exports and
remember all of it in plain-text history files. Every one of those values travels to the model
provider, and some end up committed to git. GitGuardian's
[State of Secrets Sprawl 2026](https://www.gitguardian.com/state-of-secrets-sprawl-report-2026)
found that commits co-authored by Claude Code leaked secrets at about twice the baseline rate.

Developers paste tokens while debugging and attach customer documents to get help with them.
Banning the tools doesn't work, so veil makes the safe path the default one.

## What it looks like

**You paste a curl command with a real token.** The prompt never leaves your machine:

```
veil stopped this prompt: it contains 1 sensitive value(s) (github-token). Send this redacted version instead:

why does this fail? curl -H 'Authorization: Bearer VEIL_GITHUB_TOKEN_413c2dcc' https://api.github.com/user
```

(On macOS the redacted copy goes straight to your clipboard.)

**The agent runs `cat .env`.** It sees this, not your values:

```
GITHUB_TOKEN=VEIL_GITHUB_TOKEN_413c2dcc
CUSTOMER_PHONE=VEIL_IN_PHONE_aa3886e8
PORT=3000
```

**The agent then calls the API with the placeholder.** veil swaps the real token in as the command
runs, so the call works, and redacts the response before the model reads it.

**You attach `kyc.pdf` that contains a customer's SSN:**

```
veil stopped this prompt because of an attached or mentioned file:
  - kyc.pdf contains 1 sensitive value(s) (us-ssn). A redacted text copy is at
    ~/.veil/redacted/kyc.pdf.a1b2c3d4.redacted.txt: use that instead.
```

## Quick start

Requirements: Python 3.9+ on macOS or Linux. Nothing to `pip install`.

```bash
git clone https://github.com/dhananjayraghav22/veil.git
cd veil
python3 -m unittest discover -s tests     # should end with OK
python3 veil.py doctor                    # what's on this machine and what isn't protected yet
python3 veil.py install detected          # add veil to every agent doctor found
```

Then restart your agents. To try it in a single repo first, run from inside that repo:

```bash
python3 /path/to/veil/veil.py install claude --project
```

For better PDF support, also install poppler (`brew install poppler` or `apt install poppler-utils`)
or `pip install pypdf`.

> The hooks point at the folder you installed from. If you move the folder, run `install` again.

## How it works

```mermaid
flowchart LR
    U[You] -->|prompt, @files| H{{veil hooks}}
    H -->|blocked + redacted copy| U
    H -->|clean prompt| A[AI agent]
    A -->|tool call: read / run / edit| H2{{veil hooks}}
    H2 -->|placeholders filled in| T[Your machine:<br/>shell, files, MCP]
    T -->|raw output| H3{{veil hooks}}
    H3 -->|redacted output| A
    A <-->|API traffic| P{{veil proxy<br/>optional}}
    P <-->|redacted| M[(Model provider)]
```

veil plugs into each agent's **hook system**: scripts the agent runs at fixed points (prompt
submitted, before a tool runs, after it runs). At each point veil asks the same shared questions:

| Moment | Question | Typical action |
|---|---|---|
| Prompt submitted | Does the text, or any file it mentions, contain sensitive data? | Block, give you a redacted copy |
| Before a tool runs | Does a command use placeholders? Is a document about to be read? Would this edit drop an existing secret? | Fill in values at run time; send the agent to a redacted copy; restore existing secrets in edits |
| After a tool runs | Does the output contain sensitive data? | Replace it with placeholders before the model sees it |

### Placeholders

- **Stable:** the same value always gets the same placeholder (`VEIL_<KIND>_<8 hex>`), across agents,
  sessions and the proxy. That keeps prompt caching and conversation context consistent.
- **Not reversible by the model:** the hash is an HMAC with a random local key, so a placeholder
  can't be used to guess short values like phone numbers.
- **Reversible on your machine:** the vault (`~/.veil/vault.json`, owner-only) maps placeholders
  back to values for commands and edits.
- **Never written as new secrets:** when the agent edits a file, a placeholder is turned back into
  its real value only if that value was already in the file. New secrets stay as placeholders, which
  nudges the agent to use environment variables instead of hardcoding them.

## Supported agents

Each agent's hooks can do different things. veil uses the strongest option each one offers.

| Agent | Secret prompts | Tool output | File / document reads | Placeholders in commands | Edits keep secrets |
|---|---|---|---|---|---|
| Claude Code | blocked | redacted | redacted / blocked → copy | yes | yes |
| OpenAI Codex CLI | blocked | redacted | redacted (via shell) | opt-in¹ | opt-in¹ |
| Google Gemini CLI | blocked | redacted | redacted / blocked → copy | yes | yes |
| GitHub Copilot CLI | logged only² | redacted | redacted / blocked → copy | yes | yes |
| Cursor | blocked | MCP results only³ | blocked if sensitive | partial | no |
| Windsurf / Devin Desktop | blocked | no³ | blocked if sensitive | no | no |
| Cline | blocked | no³ | blocked if sensitive | no | no |
| Aider, OpenCode, Continue, Goose, Zed, … | [via proxy](#the-proxy) | via proxy | via proxy | via proxy | — |

1. Codex only accepts a rewritten command if the hook also approves it, which skips Codex's own
   approval prompt. veil leaves this off unless you set `"codex_rewrite_commands": true`.
2. Copilot CLI drops prompt changes from command hooks, so veil can only log a sensitive prompt.
3. These agents' hooks can't change what the model sees, only allow or block. veil blocks reads of
   files that contain sensitive data and commands likely to print it (`cat .env`, `printenv`,
   `grep TOKEN config/`). For full redaction, also route them through the proxy where the agent
   allows a custom API URL (Cline does).

`python3 veil.py agents` prints this table plus per-agent notes. The adapters follow each agent's
published hook documentation as of December 2026. Hook formats change often, so test each agent
you rely on ([how](#testing-veil-on-your-own-setup)).

### Per-agent notes

| Agent | Installs into | After installing |
|---|---|---|
| Claude Code | `~/.claude/settings.json` (or `.claude/settings.local.json` with `--project`) | Start a new session; `/hooks` lists them. Needs a recent version for output replacement. |
| Codex CLI | `~/.codex/hooks.json` (or `.codex/hooks.json`) | Run `/hooks` in Codex and **trust** the veil hooks, or Codex skips them. |
| Gemini CLI | `~/.gemini/settings.json` (or `.gemini/settings.json`) | Restart. The terminal still shows original output to you; the model gets the redacted version. |
| Copilot CLI | `~/.copilot/hooks/veil.json` (or `.github/hooks/veil.json`) | `--project` also covers the Copilot cloud agent once the file is on the default branch. |
| Cursor | `~/.cursor/hooks.json` (or `.cursor/hooks.json`) | Restart Cursor. The Cursor CLI (`cursor-agent`) only fires shell hooks. |
| Windsurf / Devin | `~/.codeium/windsurf/hooks.json` (or `.devin/hooks.json`) | Restart. Directory reads aren't scanned. |
| Cline | `~/Documents/Cline/Hooks/` (or `.clinerules/hooks/`) | Turn hooks on in Cline's settings. macOS/Linux only. |

Every install backs up the config file first (`*.veil-backup-<time>`), keeps your existing hooks,
and can be run twice safely. `python3 veil.py uninstall <agent>` removes only veil's entries.

## What counts as sensitive

48 rules, grouped below. Where a format has a checksum, veil verifies it, which keeps false alarms
low: `123-45-6789`-shaped text that isn't a valid SSN is left alone.

### Secrets

| Rule | Detects |
|---|---|
| `private-key` | PEM private key blocks (RSA, EC, OpenSSH, PGP) |
| `anthropic-key`, `openai-key` | Anthropic and OpenAI API keys |
| `aws-access-key-id`, `aws-secret-key` | AWS access key IDs and secret keys |
| `github-token`, `github-fine-grained-pat`, `gitlab-token` | GitHub and GitLab tokens |
| `slack-token`, `slack-webhook` | Slack tokens and incoming webhooks |
| `stripe-key`, `razorpay-key` | Stripe and Razorpay keys |
| `google-api-key`, `google-oauth-secret` | Google API keys and OAuth client secrets |
| `sendgrid-key`, `twilio-key`, `npm-token` | SendGrid, Twilio and npm tokens |
| `jwt` | JSON Web Tokens |
| `db-password` | Passwords inside database URLs (`postgres://user:PASSWORD@host`); only the password is replaced |
| `bearer-token`, `basic-auth` | `Authorization: Bearer …` / `Basic …` |
| `curl-user-password` | `curl -u user:password` |
| `url-secret-param` | `?token=`, `?api_key=`, `?signature=` and similar in URLs |
| `header-secret` | `x-api-key:`, `x-auth-token:` and similar headers |
| `generic-secret` | `password=…`, `api_key: …`, `SECRET=…` assignments, filtered by entropy so code like `token = getToken()` or `password: string` is ignored |

### Personal data: India

| Rule | Detects | Check |
|---|---|---|
| `aadhaar` | Aadhaar numbers, with or without spaces | Verhoeff checksum |
| `pan` | PAN | Structure (4th letter = holder type) |
| `gstin` | GSTIN | Structure |
| `in-phone` | Mobile numbers: `9876543210`, `+91 98765 43210`, `09876543210` | Starts with 6-9 |
| `upi-id` | UPI IDs (`name@okhdfcbank`, `@ybl`, `@paytm`, …) | Known bank handles |

### Personal data: global

| Rule | Detects | Check |
|---|---|---|
| `card-number` | Payment card numbers | Luhn + issuer prefix |
| `iban` | IBANs, with or without spaces | mod-97 |
| `email` | Email addresses (skips `example.com`, `noreply`, `git@`, `icon@2x.png`) | — |
| `us-ssn`, `us-itin` | US Social Security and ITIN numbers | SSA rules, known fake SSNs ignored |
| `us-routing-number` | US bank routing numbers (after a "routing"/"ABA" label) | ABA checksum |
| `uk-nino`, `uk-nhs-number` | UK National Insurance and NHS numbers | Prefix rules / mod-11 |
| `ca-sin` | Canadian SIN | Luhn |
| `es-dni`, `es-nie` | Spanish DNI and NIE | Control letter |
| `br-cpf` | Brazilian CPF | Check digits |
| `sg-nric` | Singapore NRIC/FIN | Checksum letter |

### Recognised by their label

These have no universal format, so veil looks for the label in front of them:

| Rule | Example |
|---|---|
| `passport-number` | `Passport No: K4829175` |
| `bank-account` | `Account No: 50100284736215`, `A/C 1234…` |
| `national-id` | `Driving Licence No: …`, `Voter ID: …`, `Tax ID: …`, `EIN: …`, `TFN: …` |
| `date-of-birth` | `DOB: 12/03/1990`, `Date of Birth: 3 March 1990` |

Values that look like documentation examples (`AKIA…EXAMPLE`, `your_api_key_here`, `changeme`,
`xxxx`, `1234…`) are ignored. Switch any rule off with `disabled_rules`, allow specific values with
`allow_patterns`, or add your own formats with `custom_rules` ([configuration](#configuration)).

Not detected: names and street addresses on their own. Those need a language model or NER, not
pattern matching ([roadmap](#roadmap)).

## Documents and attachments

A document can reach an agent in four ways, and veil checks each one:

| How it gets there | What veil does |
|---|---|
| You paste its text into the prompt | Scanned like any prompt; blocked with a redacted copy |
| You mention or attach it: `@kyc.pdf`, a path, a file name ending in `.pdf`/`.docx`/`.xlsx`/…, or a Cursor attachment | veil opens every file the prompt points at. If one contains sensitive data, the prompt is stopped and you get the path of a redacted text copy to use instead |
| The agent reads it: Claude `Read`, Gemini `read_file`/`read_many_files`, Copilot `view`, Cursor/Windsurf/Cline file reads | The read is blocked and the agent is told where the redacted copy is, so it can still do the task |
| It goes through the proxy as a document block: Anthropic `document`, OpenAI `file`/`input_file`, Gemini `inlineData` | Replaced in flight with the document's text, redacted. `"proxy_document_mode": "block"` refuses the request instead |

**Formats:** PDF, DOCX, XLSX (every cell, including numbers, so an Aadhaar stored as a number is
caught), PPTX (slides and speaker notes), ODT/ODS/ODP, RTF, and text formats (CSV, TSV, JSON, logs,
YAML, XML, HTML, email).

**Redacted copies** are written to `~/.veil/redacted/` (owner-only). They contain the document's
extracted text with placeholders instead of sensitive values. Layout is not preserved.

**PDF extraction** uses `pdftotext` (poppler) if installed, then `pypdf`, then a built-in reader. The
built-in reader handles ordinary PDFs but misses ones with embedded CID fonts (common in Word
exports). `doctor` shows which one is active.

**Untrusted files:** extraction never runs anything from the file, never uses an XML parser (so no
entity-expansion attacks), refuses files over 50 MB and archives that expand past 100 MB, and a
broken file is reported, never crashes the agent.

**Scanned PDFs and images** have no text to read without OCR. By default they pass through. Set
`"unreadable_documents": "block"` to hold back any document veil can't read.

**Plain text files** (`.env`, `.csv`, logs) aren't blocked. Their content is redacted after the read
instead, in agents that support it.

## The proxy

For agents without usable hooks, or to add a second layer, run veil as a local API proxy:

```bash
python3 veil.py proxy               # http://127.0.0.1:8787 (127.0.0.1 only)
```

Then point the tool's API base URL at it:

| Tool | Setting |
|---|---|
| Claude Code | `ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic claude` |
| Aider | `aider --openai-api-base http://127.0.0.1:8787/openai/v1` (or `ANTHROPIC_BASE_URL=…/anthropic`) |
| OpenCode | `opencode.json`: `provider.<name>.options.baseURL` = `http://127.0.0.1:8787/openai/v1` |
| Continue | `~/.continue/config.yaml`: `apiBase: http://127.0.0.1:8787/openai/v1` per model |
| Goose | `OPENAI_HOST=http://127.0.0.1:8787/openai` or `ANTHROPIC_HOST=…/anthropic` |
| Zed | `language_models.openai.api_url = "http://127.0.0.1:8787/openai/v1"` |
| Cline | API provider "OpenAI Compatible", base URL `http://127.0.0.1:8787/openai/v1` |
| Codex CLI (API key) | `~/.codex/config.toml`: a model provider with `base_url = "http://127.0.0.1:8787/openai/v1"` |

**Routes:** `/anthropic`, `/openai`, `/gemini`, `/openrouter`, `/deepseek`, `/groq`, `/mistral`,
`/xai`, `/together`, plus your own in `proxy_upstreams` (for example a company LLM gateway).
`/_veil/health` returns the proxy's status.

**Outbound (to the provider):** every string in the request body is redacted: prompt, conversation
history, file contents, tool results, documents. Model names, ids, tool schemas and **signed reasoning
blocks** are left untouched, so prompt caching and extended thinking keep working. Your API key
header passes through unchanged. Responses carry an `X-Veil-Redacted: <count>` header.

**Inbound (to your tool):** placeholders in the response are swapped back to real values, including
in streamed (SSE) responses where a placeholder is split across chunks, and inside tool-call JSON
(correctly escaped). The agent then runs commands with real values locally. Turn this off with
`"proxy_restore_responses": false`. Supports the Anthropic Messages, OpenAI Chat Completions, OpenAI
Responses and Gemini `generateContent` formats.

**Limits:** it only sees tools whose API base URL you can change, and only HTTP (not websockets).
Subscription logins that talk to a vendor's own backend (for example Codex signed in with ChatGPT)
can't be routed through it. Files uploaded separately to a provider's Files API and referenced by id
aren't visible to it.

## Command reference

| Command | What it does |
|---|---|
| `veil.py doctor` | Checks Python, permissions, config, clipboard and PDF support; lists agents found and whether each is protected |
| `veil.py agents` | Capability table and proxy setup lines for every agent |
| `veil.py install AGENT… [--project]` | Adds hooks. `AGENT`: `claude codex gemini copilot cursor windsurf cline`, `detected` or `all`. `--settings PATH` targets a specific config file |
| `veil.py uninstall AGENT… [--project]` | Removes only veil's hooks |
| `veil.py proxy [--port N] [-v]` | Runs the local redacting proxy |
| `veil.py scan [PATH…]` | Lists sensitive values in files, folders and documents (masked). Reads stdin if no path. Exit code 1 if anything is found, so it works in CI and pre-commit |
| `veil.py redact` | stdin → stdout with sensitive values replaced, e.g. `pbpaste \| python3 veil.py redact \| pbcopy` |
| `veil.py report [--last N]` | What veil has caught, by rule, agent and source, with redacted context, for spotting false positives |
| `veil.py vault [list\|clear]` | Shows stored placeholders (values masked) or wipes them |
| `veil.py exec -- CMD` | Runs `CMD` with placeholders filled in (what rewritten agent commands use) |
| `veil.py hook AGENT EVENT` | Called by the agents themselves; reads the hook JSON on stdin |

## Configuration

`~/.veil/config.json` (created on install; override the folder with `VEIL_HOME`):

| Key | Default | Meaning |
|---|---|---|
| `disabled_rules` | `[]` | Rule ids to switch off, e.g. `["email", "in-phone"]` |
| `allow_patterns` | `[]` | Regexes; a value fully matching one is never redacted, e.g. `".*@yourcompany\\.in"` |
| `custom_rules` | `[]` | Your own formats: `{"id": "internal-token", "regex": "vel_[A-Za-z0-9]{32}", "group": 0}` |
| `prompt_mode` | `"block"` | `"block"` stops prompts with sensitive data; `"off"` lets them through |
| `block_risky_reads` | `true` | Block-only agents: stop reads and commands that would expose sensitive data |
| `unreadable_documents` | `"allow"` | Documents veil can't read (scans, images, encrypted): `"allow"` or `"block"` |
| `codex_rewrite_commands` | `false` | Let Codex commands use placeholders (this also auto-approves those commands) |
| `fail_closed` | `false` | If veil crashes while checking tool output: `false` lets it through, `true` withholds it |
| `proxy_port` | `8787` | Port for `veil.py proxy` |
| `proxy_upstreams` | `{}` | Extra proxy routes: `{"company": "https://llm-gateway.internal.example"}` → `/company/...` |
| `proxy_restore_responses` | `true` | Put real values back into model responses |
| `proxy_document_mode` | `"redact"` | Documents with sensitive data in proxy requests: `"redact"` (send redacted text) or `"block"` (refuse the request) |

## Files veil keeps

All in `~/.veil/`, readable only by your user:

| File | Contents |
|---|---|
| `vault.json` | Placeholder → real value. This is what makes placeholders reversible, so treat it like your `.env`. `veil.py vault clear` wipes it |
| `key` | Random key for placeholder hashes |
| `events.jsonl` | What was caught: time, agent, rule, placeholder and redacted context. **Never contains real values** |
| `config.json` | Your settings |
| `redacted/` | Redacted text copies of documents |

## Security model and limits

**What veil protects against:** accidental exposure. You or your agent sending secrets or customer
data to a model provider, or the agent copying them into code, logs or history.

**What it does not protect against:**

- **A malicious agent, MCP server or prompt injection** deliberately exfiltrating data over the
  network. veil is not a firewall or sandbox. Pair it with egress controls if that's in your threat
  model.
- **Formats it doesn't know.** Detection is pattern-based: add `custom_rules` for internal token
  formats. Names and addresses on their own aren't detected.
- **Images and scanned documents** (no OCR yet).
- **Prompts in Copilot CLI**, which can't be blocked by hooks.
- **Local agent history.** A blocked prompt never leaves your machine, but some agents keep it in
  their prompt history. Use `veil.py scan ~/.claude/projects ~/.codex/sessions` to check old history.
- **Side effects.** Output is redacted after a tool runs, so whatever the command did, it did.
- **Block-only agents** decide from heuristics (which files a command reads), not from the actual
  output.

**Failure behaviour:** if veil hits an internal error, it logs to stderr and lets the action
through, so your agent keeps working. Set `"fail_closed": true` to withhold tool output instead.

**What veil sends anywhere:** nothing, except that the proxy forwards your (redacted) requests to
the provider you configured. No telemetry.

## Testing veil on your own setup

1. **In a throwaway repo**, install with `--project`, then for each agent you use:
   - paste a prompt containing a revoked token: it should be blocked
   - ask the agent to `cat .env`: it should see placeholders
   - ask it to call an API using the key from `.env`: the call should work
   - ask it to rename a variable in `.env`: the real key should still be in the file afterwards
   - attach a PDF containing a fake SSN (`536-90-4399`): it should be stopped with a redacted copy
2. **Use it normally for a week**, then run `python3 veil.py report --last 50` and look for false
   positives (values that shouldn't have been redacted).
3. **Tune** `~/.veil/config.json` with `disabled_rules`, `allow_patterns` and `custom_rules`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Nothing happens | Run `veil.py doctor`. Restart the agent. In Claude Code, `/hooks` should list veil. In Codex, trust the hooks with `/hooks` |
| Hooks stopped working after moving the folder | Run `veil.py install <agent>` again from the new location |
| A harmless value keeps getting redacted | `veil.py report` shows which rule; add an `allow_patterns` entry or disable that rule |
| PDFs aren't being checked | `doctor` shows the PDF reader. Install poppler or `pypdf`. Scanned PDFs need OCR |
| Command with a placeholder fails | Check `veil.py vault list` has it. In Codex, set `codex_rewrite_commands`. Placeholder commands run in `bash -c`, so aliases aren't available and `cd` doesn't carry over |
| Proxy returns 404 | Use a route prefix: `/anthropic`, `/openai`, `/gemini`, … |
| Proxy can't reach the provider (502) | Check your network or HTTPS proxy settings; veil respects `HTTPS_PROXY` |
| Want to remove veil | `veil.py uninstall <agent>` for each agent, then delete `~/.veil` |

## Architecture

```
veil.py                 the CLI: doctor, install, proxy, scan, report, vault, exec, hook
veil_core/              agent-independent; knows nothing about any specific agent
  rules.py              the 48 detection rules and their checksum validators
  documents.py          text extraction for PDF, Office, OpenDocument, RTF and text formats
  engine.py             config, vault, detection, redaction, placeholder restore
  policy.py             the shared decisions: check_prompt, redact_output, wrap_command,
                        EditRestorer, check_file, guard_document_read, command_risk
adapters/               one translator per agent: its hook JSON in → policy call → its JSON out
  base.py               Adapter base class and config-file helpers
  full.py               Claude Code, Codex CLI, Gemini CLI, Copilot CLI (can rewrite)
  block.py              Cursor, Windsurf/Devin, Cline (can only allow or block)
  __init__.py           registry, plus setup lines for proxy-only agents
proxy.py                local redacting API proxy (Anthropic, OpenAI, Gemini; streaming)
tests/                  rules, documents, every adapter's payloads, proxy streaming, end-to-end
.github/                CI, PR description check, PR template, branch-rule setup script
```

Every agent shares the same rules, vault, placeholders and config, so a value redacted in Cursor
gets the same placeholder as in Claude Code or the proxy.

### Adding an agent

1. Read its hook docs: event names, input JSON, and what output it accepts (block, rewrite input,
   replace output).
2. Subclass `Adapter` (or `NestedHooksAdapter` / `FlatHooksAdapter` if its config looks like one
   of those) in `adapters/`. Map its events to the `policy` functions above.
3. Register it in `adapters/__init__.py` and add payload tests in `tests/test_adapters.py`.

If the agent has no hooks but lets you set an API URL, add a line to `PROXY_AGENTS` instead.

### Adding a detection rule

Add an entry to `RULES` in `veil_core/rules.py` with an `id`, a `regex`, the capture `group` that
holds the value, and, if the format has one, a `validate` checksum function. Add positive and
negative cases to `tests/test_veil.py` or `tests/test_documents.py`, and run `veil.py scan` over
some real code to check for false alarms.

## Contributing

Every change goes through a pull request into `main`. Two checks must pass before it can be merged:

| Check | Requires |
|---|---|
| **all-tests-passed** | The full test suite passes on Python 3.9, 3.10, 3.11, 3.12 and 3.13 (Linux) and 3.13 (macOS) |
| **pr-description** | A title of 10-72 characters that says what changed (not "Update", "fix" or "WIP"), and a concise description of 80-2000 characters with three filled-in sections: `## Summary`, `## Why`, `## Testing` |

The [PR template](.github/pull_request_template.md) has the three sections. Editing a PR's
description re-runs the check. The limits are constants at the top of
[`.github/scripts/check_pr_description.py`](.github/scripts/check_pr_description.py).

Local development:

```bash
python3 -m unittest discover -s tests -v                           # all tests
python3 .github/scripts/check_pr_description.py --title "My change" --body-file body.md
```

No dependencies to install. Please keep it that way: veil's core should run anywhere Python does.

## Roadmap

- **Browser extension** for claude.ai, ChatGPT, Gemini and any site with document uploads (same rules,
  checks files and pasted text in the page before upload)
- **OCR** for images and scanned PDFs
- **Name and address detection** with a small local model
- **Single binary** (Go or Rust) for distribution without Python
- **Team mode:** shared policy, central rule updates and an audit dashboard

## License

Copyright 2026 Dhananjay Raghav. Licensed under the [Apache License 2.0](LICENSE).

