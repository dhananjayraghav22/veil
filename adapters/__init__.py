"""Registry of supported agents.

HOOK_ADAPTERS: agents veil plugs into directly through their hook systems.
PROXY_AGENTS: agents without usable hooks; veil protects them through
`veil.py proxy` by pointing their API base URL at it.

To add a new agent with hooks, write an Adapter subclass (see base.py) and
add it to HOOK_ADAPTERS. The detection rules and policy are shared, so a new
adapter is usually 50-100 lines of translation.
"""

from .block import Cline, Cursor, Windsurf
from .full import ClaudeCode, Codex, CopilotCLI, GeminiCLI

HOOK_ADAPTERS = {a.name: a for a in (ClaudeCode(), Codex(), GeminiCLI(), CopilotCLI(),
                                     Cursor(), Windsurf(), Cline())}

# name -> (title, binaries/dirs to detect, how to point it at the proxy)
P = "http://127.0.0.1:{port}"
PROXY_AGENTS = {
    "aider": ("Aider", ("aider",), (),
              "aider --openai-api-base " + P + "/openai/v1   (or ANTHROPIC_BASE_URL=" + P + "/anthropic)"),
    "opencode": ("OpenCode", ("opencode",), ("~/.config/opencode",),
                 'in opencode.json, set provider.<name>.options.baseURL to ' + P + "/openai/v1 or /anthropic/v1"),
    "continue": ("Continue", (), ("~/.continue",),
                 'in ~/.continue/config.yaml, set apiBase: ' + P + "/openai/v1 for each model"),
    "goose": ("Goose", ("goose",), ("~/.config/goose",),
              "set OPENAI_HOST=" + P + "/openai or ANTHROPIC_HOST=" + P + "/anthropic"),
    "zed": ("Zed (agent panel)", ("zed",), ("~/.config/zed",),
            'in Zed settings, language_models.openai.api_url = "' + P + '/openai/v1"'),
    "cline-proxy": ("Cline (full redaction)", (), ("~/Documents/Cline",),
                    "API Provider: OpenAI Compatible, Base URL " + P + "/openai/v1 (or Anthropic with custom base URL " + P + "/anthropic)"),
    "claude-proxy": ("Claude Code (alternative to hooks)", ("claude",), (),
                     "ANTHROPIC_BASE_URL=" + P + "/anthropic claude"),
    "codex-proxy": ("Codex CLI with an API key", ("codex",), (),
                    "in ~/.codex/config.toml add a model provider with base_url = \"" + P + "/openai/v1\""),
}


def get(name):
    return HOOK_ADAPTERS.get(name)
