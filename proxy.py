"""veil proxy: agent-independent protection at the API layer.

Run it locally and point any AI tool's API base URL at it:

    python3 veil.py proxy                    # listens on 127.0.0.1:8787
    ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic claude
    aider --openai-api-base http://127.0.0.1:8787/openai/v1

Every request body is redacted before it leaves your machine (prompts, file
contents, tool results, history). Responses are restored on the way back, so
when the model writes a placeholder into a command or tool call, the agent
receives the real value and runs it locally. Works for streaming (SSE) and
non-streaming responses in the Anthropic, OpenAI (Chat Completions and
Responses) and Gemini formats.

The proxy only sees traffic for tools that let you change their API base URL,
and only over HTTP (not websockets).
"""

import base64
import copy
import json
import re
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from veil_core import documents
from veil_core.engine import VERSION, Redactor, Vault, load_config, restore

DEFAULT_PORT = 8787

DEFAULT_UPSTREAMS = {
    "anthropic": "https://api.anthropic.com",
    "openai": "https://api.openai.com",
    "gemini": "https://generativelanguage.googleapis.com",
    "openrouter": "https://openrouter.ai/api",
    "deepseek": "https://api.deepseek.com",
    "groq": "https://api.groq.com/openai",
    "mistral": "https://api.mistral.ai",
    "xai": "https://api.x.ai",
    "together": "https://api.together.xyz",
}

# Never touch these: ids, model names, schemas, and signed/encrypted reasoning
SKIP_KEYS = {
    "model", "id", "tool_use_id", "tool_call_id", "call_id", "item_id", "signature",
    "encrypted_content", "thoughtSignature", "thought_signature", "type", "role", "name",
    "tools", "tool_choice", "response_format", "metadata", "previous_response_id",
    "stop", "stop_sequences", "safetySettings", "generationConfig", "toolConfig",
    "cachedContent", "cache_control", "inlineData", "inline_data", "fileData",
    "image_url", "source", "data", "thinking",
}
SKIP_TYPES = {"thinking", "redacted_thinking", "reasoning", "image", "input_image", "image_url"}

STREAM_KEYS = {"text", "partial_json", "content", "arguments", "delta"}
JSON_STRING_KEYS = {"partial_json", "arguments"}
HOP_HEADERS = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
               "trailers", "transfer-encoding", "upgrade", "host", "content-length",
               "accept-encoding"}

# A placeholder that may continue in the next streamed chunk
PARTIAL_PH = re.compile(r"V(?:E(?:I(?:L(?:_[A-Za-z0-9_]{0,80})?)?)?)?$")


def _skip_dict(d):
    return d.get("type") in SKIP_TYPES or d.get("thought") is True


# --------------------------------------------------------------------------
# Requests (outbound): redact
# --------------------------------------------------------------------------


class DocumentBlocked(Exception):
    pass


def _data_url(s):
    m = re.match(r"data:([^;,]+)?(?:;[^,]*)?;base64,(.*)$", s or "", re.S)
    return (m.group(1) or "", base64.b64decode(m.group(2))) if m else (None, None)


def _document_in(obj):
    """If obj is a document attachment in any provider's format, return
    (raw_bytes_or_None, text_or_None, name, shape). Images return None."""
    t = obj.get("type")
    if t == "document":                                   # Anthropic
        src = obj.get("source") or {}
        name = obj.get("title") or "document"
        if src.get("type") == "base64":
            return base64.b64decode(src.get("data") or ""), None, name, "anthropic"
        if src.get("type") == "text":
            return None, src.get("data") or "", name, "anthropic"
        return None
    if t == "file" and isinstance(obj.get("file"), dict):  # OpenAI Chat Completions
        f = obj["file"]
        mime, data = _data_url(f.get("file_data"))
        return (data, None, f.get("filename") or "document", "openai") if data is not None else None
    if t == "input_file":                                 # OpenAI Responses
        mime, data = _data_url(obj.get("file_data"))
        return (data, None, obj.get("filename") or "document", "responses") if data is not None else None
    inline = obj.get("inlineData") or obj.get("inline_data")  # Gemini
    if isinstance(inline, dict):
        mime = inline.get("mimeType") or inline.get("mime_type") or ""
        if mime.startswith(("image/", "audio/", "video/")):
            return None
        return base64.b64decode(inline.get("data") or ""), None, "document", "gemini"
    return None


def _handle_document(obj, red, source, cfg):
    found = _document_in(obj)
    if not found:
        return None
    data, text, name, shape = found
    if text is None:
        ex = documents.extract_bytes(data, name)
        if not ex.ok:
            if cfg.get("unreadable_documents", "allow") == "block":
                raise DocumentBlocked(f"veil could not read the attached document {name} "
                                      f"({ex.error}), so the request was not sent.")
            return obj, 0
        text = ex.text
    redacted, n = red.redact_text(text, "proxy-document")
    if not n:
        return obj, 0
    if cfg.get("proxy_document_mode", "redact") == "block":
        raise DocumentBlocked(f"veil blocked this request: the attached document {name} contains "
                              f"{n} sensitive value(s) ({', '.join(red.kinds())}).")
    body = (f"[Document: {name}. veil extracted its text and replaced {n} sensitive value(s) "
            f"with placeholders; the original layout is not preserved.]\n\n{redacted}")
    new = {"anthropic": {"type": "text", "text": body}, "openai": {"type": "text", "text": body},
           "responses": {"type": "input_text", "text": body}, "gemini": {"text": body}}[shape]
    if "cache_control" in obj:
        new["cache_control"] = obj["cache_control"]
    return new, n


def redact_request(obj, red, source, cfg=None):
    if isinstance(obj, dict):
        handled = _handle_document(obj, red, source, cfg or {})
        if handled is not None:
            return handled
    if isinstance(obj, str):
        return red.redact_text(obj, source)
    if isinstance(obj, list):
        total, out = 0, []
        for x in obj:
            v, n = redact_request(x, red, source, cfg)
            out.append(v)
            total += n
        return out, total
    if isinstance(obj, dict):
        if _skip_dict(obj):
            return obj, 0
        total, out = 0, {}
        for k, v in obj.items():
            if k in SKIP_KEYS:
                out[k] = v
                continue
            nv, n = redact_request(v, red, source, cfg)
            out[k] = nv
            total += n
        return out, total
    return obj, 0


# --------------------------------------------------------------------------
# Responses (inbound): restore
# --------------------------------------------------------------------------


def _restore_str(s, vault, json_escape):
    return restore(s, vault, json_escape=json_escape)[0]


def restore_response(obj, vault, parent_key=None, etype=""):
    if isinstance(obj, str):
        esc = parent_key in JSON_STRING_KEYS or (parent_key == "delta" and "arguments" in etype)
        return _restore_str(obj, vault, esc)
    if isinstance(obj, list):
        return [restore_response(x, vault, parent_key, etype) for x in obj]
    if isinstance(obj, dict):
        if _skip_dict(obj):
            return obj
        return {k: (v if k in SKIP_KEYS else restore_response(v, vault, k, etype)) for k, v in obj.items()}
    return obj


def _event_type(obj, name):
    return (obj.get("type") if isinstance(obj, dict) and isinstance(obj.get("type"), str) else None) \
        or name or "chunk"


def _is_terminal(obj, etype):
    if etype.endswith(("_stop", ".done", ".completed", ".failed", ".incomplete", "message_delta")):
        return True
    for c in obj.get("choices") or []:
        if isinstance(c, dict) and c.get("finish_reason"):
            return True
    for c in obj.get("candidates") or []:
        if isinstance(c, dict) and c.get("finishReason"):
            return True
    return False


def _is_streaming(obj, etype):
    return "delta" in etype or "choices" in obj or "candidates" in obj


def _stream_leaves(obj, path=(), sig=()):
    """Yield (path, key_signature) for each streamed text leaf."""
    if isinstance(obj, dict):
        if _skip_dict(obj):
            return
        extra = tuple(obj[k] for k in ("index", "output_index", "content_index", "item_id")
                      if k in obj and isinstance(obj[k], (int, str)))
        for k, v in obj.items():
            if k in SKIP_KEYS and k not in ("delta",):
                continue
            if isinstance(v, str) and k in STREAM_KEYS:
                yield path + (k,), sig + extra + (k,)
            elif isinstance(v, (dict, list)):
                yield from _stream_leaves(v, path + (k,), sig + extra + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            pos = v.get("index", i) if isinstance(v, dict) else i
            yield from _stream_leaves(v, path + (i,), sig + (pos,))


def _get(obj, path):
    for p in path[:-1]:
        obj = obj[p]
    return obj, path[-1]


def _blank_stream_text(obj):
    for path, _ in list(_stream_leaves(obj)):
        c, k = _get(obj, path)
        c[k] = ""


def _strip_for_synthetic(obj):
    if isinstance(obj, dict):
        for k in ("usage", "usageMetadata", "logprobs"):
            obj.pop(k, None)
        if "function" in obj and isinstance(obj["function"], dict):
            obj.pop("id", None)
            obj.pop("type", None)
            obj["function"].pop("name", None)
        for v in obj.values():
            _strip_for_synthetic(v)
    elif isinstance(obj, list):
        for v in obj:
            _strip_for_synthetic(v)


class SSERestorer:
    """Restores placeholders in a Server-Sent Events stream.

    A placeholder can be split across two chunks ("...VEIL_GITH" + "UB_TOKEN_1a2b3c4d").
    The tail that might be the start of a placeholder is held back and sent with the
    next chunk for the same text stream. Held text is flushed as a small extra event
    before the stream moves on to anything else.
    """

    def __init__(self, vault):
        self.vault = vault
        self.lines = []
        self.held = {}       # sig -> held text
        self.templates = {}  # sig -> (event_name, obj, path, etype)

    def feed(self, raw):
        line = raw.decode("utf-8", "replace")
        if line in ("\n", "\r\n"):
            ev, self.lines = self.lines, []
            return self._event(ev).encode() if ev else b""
        self.lines.append(line.rstrip("\r\n"))
        return b""

    def close(self):
        out = self._event(self.lines) if self.lines else ""
        self.lines = []
        return (out + self._flush_all()).encode()

    @staticmethod
    def _serialize(name, others, data):
        s = "".join(f"{o}\n" for o in others)
        if name:
            s += f"event: {name}\n"
        return s + "".join(f"data: {d}\n" for d in data.split("\n")) + "\n"

    def _synthetic(self, sig):
        text = self.held.pop(sig, "")
        if not text or sig not in self.templates:
            return ""
        name, tmpl, path, etype = self.templates[sig]
        obj = copy.deepcopy(tmpl)
        _blank_stream_text(obj)
        _strip_for_synthetic(obj)
        c, k = _get(obj, path)
        c[k] = _restore_str(text, self.vault, self._esc(k, etype))
        return self._serialize(name, [], json.dumps(obj, ensure_ascii=False))

    def _flush_all(self, keep=()):
        return "".join(self._synthetic(sig) for sig in list(self.held) if sig not in keep)

    @staticmethod
    def _esc(key, etype):
        return key in JSON_STRING_KEYS or (key == "delta" and "arguments" in etype)

    def _event(self, lines):
        name, data, others = None, [], []
        for ln in lines:
            if ln.startswith("event:"):
                name = ln[6:].strip()
            elif ln.startswith("data:"):
                data.append(ln[5:][1:] if ln[5:].startswith(" ") else ln[5:])
            else:
                others.append(ln)
        payload = "\n".join(data)
        if not data:
            return "\n".join(others) + "\n\n" if others else "\n"
        try:
            obj = json.loads(payload)
        except ValueError:
            return self._flush_all() + self._serialize(name, others, payload)
        if not isinstance(obj, dict):
            return self._flush_all() + self._serialize(name, others, payload)

        etype = _event_type(obj, name)
        leaves = list(_stream_leaves(obj))
        sigs = {(etype,) + s for _, s in leaves}
        prefix = self._flush_all(keep=sigs)
        if _is_terminal(obj, etype) or not _is_streaming(obj, etype):
            # last chunk of this stream: join any held text and restore everything
            for path, s in leaves:
                sig = (etype,) + s
                if sig in self.held:
                    c, k = _get(obj, path)
                    c[k] = self.held.pop(sig) + c[k]
            prefix += self._flush_all()
            obj = restore_response(obj, self.vault, etype=etype)
            return prefix + self._serialize(name, others, json.dumps(obj, ensure_ascii=False))

        template = copy.deepcopy(obj)
        for path, s in leaves:
            sig = (etype,) + s
            c, k = _get(obj, path)
            buf = self.held.pop(sig, "") + c[k]
            m = PARTIAL_PH.search(buf)
            cut = m.start() if m else len(buf)
            c[k] = _restore_str(buf[:cut], self.vault, self._esc(k, etype))
            if cut < len(buf):
                self.held[sig] = buf[cut:]
                self.templates[sig] = (name, template, path, etype)
        # restore other strings that arrive whole, e.g. Gemini functionCall args (ids are skipped)
        obj = restore_response(obj, self.vault, etype=etype)
        return prefix + self._serialize(name, others, json.dumps(obj, ensure_ascii=False))


# --------------------------------------------------------------------------
# HTTP server
# --------------------------------------------------------------------------


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"veil-proxy/{VERSION}"

    def log_message(self, fmt, *args):
        if self.server.verbose:
            sys.stderr.write("veil proxy: " + (fmt % args) + "\n")

    def _send_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            chunks = []
            while True:
                size = int(self.rfile.readline().strip() or b"0", 16)
                if size == 0:
                    self.rfile.readline()
                    break
                chunks.append(self.rfile.read(size))
                self.rfile.readline()
            return b"".join(chunks)
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _chunk(self, data):
        if data:
            self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
            self.wfile.flush()

    def _handle(self, method):
        if self.path.startswith("/_veil/health"):
            return self._send_json(200, {"ok": True, "version": VERSION})
        m = re.match(r"^/([^/?]+)(.*)$", self.path)
        cfg = load_config()
        upstreams = dict(DEFAULT_UPSTREAMS, **(cfg.get("proxy_upstreams") or {}))
        if not m or m.group(1) not in upstreams:
            return self._send_json(404, {"error": f"veil proxy: unknown route. Use one of "
                                                  f"/{', /'.join(sorted(upstreams))}"})
        url = upstreams[m.group(1)].rstrip("/") + m.group(2)
        body = self._read_body()

        n = 0
        if body and "json" in self.headers.get("Content-Type", "application/json"):
            try:
                obj = json.loads(body)
                red = Redactor(cfg)
                red.agent = f"proxy:{m.group(1)}"
                new, n = redact_request(obj, red, "proxy-request", cfg)
                red.finish()
                if n:
                    body = json.dumps(new, ensure_ascii=False).encode()
            except ValueError:
                pass
            except DocumentBlocked as e:
                return self._send_json(400, {"type": "error", "error": {
                    "type": "veil_blocked", "message": str(e)}})

        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_HEADERS}
        headers["Accept-Encoding"] = "identity"
        req = urllib.request.Request(url, data=body if method not in ("GET", "HEAD") else None,
                                     headers=headers, method=method)
        try:
            resp = urllib.request.urlopen(req, timeout=600)
        except urllib.error.HTTPError as e:
            resp = e
        except (urllib.error.URLError, OSError) as e:
            return self._send_json(502, {"error": f"veil proxy could not reach {url}: {e}"})

        status = getattr(resp, "status", None) or resp.code
        ctype = resp.headers.get("Content-Type", "")
        do_restore = cfg.get("proxy_restore_responses", True)
        self.send_response(status)
        for k, v in resp.headers.items():
            if k.lower() not in HOP_HEADERS and k.lower() not in ("date", "server"):
                self.send_header(k, v)
        if n:
            self.send_header("X-Veil-Redacted", str(n))

        if "text/event-stream" in ctype:
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            sse = SSERestorer(Vault()) if do_restore else None
            while True:
                line = resp.readline()
                if not line:
                    break
                self._chunk(sse.feed(line) if sse else line)
            if sse:
                self._chunk(sse.close())
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            return

        data = resp.read()
        if do_restore and "json" in ctype and b"VEIL_" in data:
            try:
                data = json.dumps(restore_response(json.loads(data), Vault()), ensure_ascii=False).encode()
            except ValueError:
                pass
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")

    def do_PATCH(self):
        self._handle("PATCH")

    def do_DELETE(self):
        self._handle("DELETE")

    def do_HEAD(self):
        self._handle("HEAD")


def serve(port=DEFAULT_PORT, host="127.0.0.1", verbose=False):
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    srv.verbose = verbose
    cfg = load_config()
    routes = sorted(dict(DEFAULT_UPSTREAMS, **(cfg.get("proxy_upstreams") or {})))
    print(f"veil proxy {VERSION} on http://{host}:{port}")
    print("routes: " + ", ".join(f"/{r}" for r in routes))
    print("Point your tool's API base URL at one of these. Ctrl-C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
