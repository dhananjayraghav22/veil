"""The proxy: request redaction, response restore, streaming with split placeholders,
and an end-to-end run against a fake upstream API."""

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import proxy  # noqa: E402
from veil_core import engine  # noqa: E402

GH = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
PW = 'p"a\\ss' + "Wd9#Qz7!xK"   # needs JSON escaping inside tool arguments


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["VEIL_HOME"] = self.tmp.name
        r = engine.Redactor()
        red, _ = r.redact_text(f"token {GH}")
        r.finish()
        self.ph = engine.PLACEHOLDER_RE.search(red).group(0)
        v = engine.Vault()
        self.ph_pw = v.placeholder("db-password", PW)
        v.save()

    def tearDown(self):
        self.tmp.cleanup()


class RequestRedactionTests(Base):
    def test_anthropic_request(self):
        req = {"model": "claude-x", "system": [{"type": "text", "text": f"key {GH}"}],
               "messages": [
                   {"role": "user", "content": f"use {GH}"},
                   {"role": "assistant", "content": [
                       {"type": "thinking", "thinking": f"saw {GH}", "signature": "sig"},
                       {"type": "tool_use", "id": "tu_1", "name": "Bash", "input": {"command": f"curl {GH}"}}]},
                   {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu_1",
                                                 "content": f"echo {GH}"}]}],
               "tools": [{"name": "Bash", "description": "run", "input_schema": {}}]}
        red = engine.Redactor()
        new, n = proxy.redact_request(req, red, "t")
        self.assertEqual(n, 4)
        s = json.dumps(new)
        # thinking is signed: left exactly as it was
        self.assertEqual(new["messages"][1]["content"][0], req["messages"][1]["content"][0])
        self.assertEqual(s.count(GH), 1)
        self.assertEqual(new["model"], "claude-x")
        self.assertEqual(new["messages"][1]["content"][1]["id"], "tu_1")

    def test_gemini_request_skips_thought_parts(self):
        req = {"contents": [{"role": "model", "parts": [{"text": f"x {GH}", "thought": True},
                                                        {"text": f"y {GH}"}]}]}
        new, n = proxy.redact_request(req, engine.Redactor(), "t")
        self.assertEqual(n, 1)


class ResponseRestoreTests(Base):
    def test_openai_tool_arguments_json_escaped(self):
        resp = {"choices": [{"message": {"tool_calls": [{"id": "c1", "type": "function", "function": {
            "name": "run", "arguments": json.dumps({"cmd": f"mysql -p{self.ph_pw}"})}}]}}]}
        out = proxy.restore_response(resp, engine.Vault())
        args = json.loads(out["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"])
        self.assertEqual(args["cmd"], f"mysql -p{PW}")

    def test_anthropic_thinking_not_restored(self):
        resp = {"content": [{"type": "thinking", "thinking": self.ph, "signature": "s"},
                            {"type": "text", "text": f"use {self.ph}"}]}
        out = proxy.restore_response(resp, engine.Vault())
        self.assertEqual(out["content"][0]["thinking"], self.ph)
        self.assertEqual(out["content"][1]["text"], f"use {GH}")


def sse(events):
    out = []
    for name, obj in events:
        s = (f"event: {name}\n" if name else "") + "data: " + (obj if isinstance(obj, str) else json.dumps(obj)) + "\n\n"
        out.append(s)
    return "".join(out)


def run_sse(text, vault):
    r = proxy.SSERestorer(vault)
    out = b""
    for line in text.encode().splitlines(keepends=True):
        out += r.feed(line)
    out += r.close()
    return out.decode()


def parse_sse(text):
    events = []
    for block in text.strip().split("\n\n"):
        name, data = None, []
        for ln in block.split("\n"):
            if ln.startswith("event:"):
                name = ln[6:].strip()
            elif ln.startswith("data:"):
                data.append(ln[6:])
        d = "\n".join(data)
        events.append((name, d if d == "[DONE]" else json.loads(d)))
    return events


class StreamingTests(Base):
    def split(self, s, sizes):
        out, i = [], 0
        for n in sizes:
            out.append(s[i:i + n])
            i += n
        out.append(s[i:])
        return [x for x in out if x]

    def test_anthropic_text_split_across_chunks(self):
        full = f"Run curl with {self.ph} now. Very good"
        parts = self.split(full, [17, 6, 9, 3, 30])
        evs = [("message_start", {"type": "message_start", "message": {"content": []}}),
               ("content_block_start", {"type": "content_block_start", "index": 0,
                                        "content_block": {"type": "text", "text": ""}})]
        evs += [("content_block_delta", {"type": "content_block_delta", "index": 0,
                                         "delta": {"type": "text_delta", "text": p}}) for p in parts]
        evs += [("content_block_stop", {"type": "content_block_stop", "index": 0}),
                ("message_stop", {"type": "message_stop"})]
        out = parse_sse(run_sse(sse(evs), engine.Vault()))
        text = "".join(o["delta"]["text"] for n, o in out if n == "content_block_delta")
        self.assertEqual(text, full.replace(self.ph, GH))
        # order preserved: all deltas come before content_block_stop
        names = [n for n, _ in out]
        self.assertLess(max(i for i, n in enumerate(names) if n == "content_block_delta"),
                        names.index("content_block_stop"))

    def test_anthropic_tool_input_json_split(self):
        args = json.dumps({"command": f"mysql -p{self.ph_pw} -e 'select 1'"})
        parts = self.split(args, [20, 4, 11, 5])
        evs = [("content_block_delta", {"type": "content_block_delta", "index": 1,
                                        "delta": {"type": "input_json_delta", "partial_json": p}}) for p in parts]
        evs.append(("content_block_stop", {"type": "content_block_stop", "index": 1}))
        out = parse_sse(run_sse(sse(evs), engine.Vault()))
        js = "".join(o["delta"]["partial_json"] for n, o in out if n == "content_block_delta")
        self.assertEqual(json.loads(js)["command"], f"mysql -p{PW} -e 'select 1'")

    def test_openai_chat_stream(self):
        full = f"token is {self.ph}"
        parts = self.split(full, [12, 5, 7])
        evs = [(None, {"id": "c", "choices": [{"index": 0, "delta": {"content": p}, "finish_reason": None}]})
               for p in parts]
        evs += [(None, {"id": "c", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}), (None, "[DONE]")]
        out = parse_sse(run_sse(sse(evs), engine.Vault()))
        text = "".join(o["choices"][0]["delta"].get("content", "") for _, o in out if o != "[DONE]")
        self.assertEqual(text, f"token is {GH}")
        self.assertEqual(out[-1][1], "[DONE]")

    def test_openai_tool_call_stream_no_duplicate_ids(self):
        args = json.dumps({"cmd": f"echo {self.ph}"})
        parts = self.split(args, [14, 3])
        evs = [(None, {"choices": [{"index": 0, "delta": {"tool_calls": [
            {"index": 0, "id": "call_1", "type": "function", "function": {"name": "sh", "arguments": parts[0]}}]}}]})]
        evs += [(None, {"choices": [{"index": 0, "delta": {"tool_calls": [
            {"index": 0, "function": {"arguments": p}}]}}]}) for p in parts[1:]]
        evs += [(None, {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})]
        out = parse_sse(run_sse(sse(evs), engine.Vault()))
        ids = [tc.get("id") for _, o in out for c in o["choices"] for tc in c["delta"].get("tool_calls", []) if tc.get("id")]
        self.assertEqual(ids, ["call_1"])
        js = "".join(tc["function"].get("arguments", "") for _, o in out for c in o["choices"]
                     for tc in c["delta"].get("tool_calls", []))
        self.assertEqual(json.loads(js)["cmd"], f"echo {GH}")

    def test_responses_api_stream(self):
        full = f"Use {self.ph}."
        parts = self.split(full, [8, 8])
        evs = [(f"response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1",
                                               "output_index": 0, "content_index": 0, "delta": p}) for p in parts]
        evs.append(("response.output_text.done", {"type": "response.output_text.done", "item_id": "m1",
                                                  "output_index": 0, "content_index": 0, "text": full}))
        out = parse_sse(run_sse(sse(evs), engine.Vault()))
        text = "".join(o["delta"] for n, o in out if n.endswith(".delta"))
        self.assertEqual(text, f"Use {GH}.")
        self.assertEqual(out[-1][1]["text"], f"Use {GH}.")

    def test_gemini_stream(self):
        full = f"key {self.ph} ok"
        parts = self.split(full, [9, 10])
        evs = [(None, {"candidates": [{"content": {"parts": [{"text": p}]}, "index": 0}]}) for p in parts]
        evs[-1][1]["candidates"][0]["finishReason"] = "STOP"
        out = parse_sse(run_sse(sse(evs), engine.Vault()))
        text = "".join(o["candidates"][0]["content"]["parts"][0]["text"] for _, o in out)
        self.assertEqual(text, f"key {GH} ok")

    def test_text_ending_in_V_not_lost(self):
        evs = [(None, {"choices": [{"index": 0, "delta": {"content": "Mark IV"}}]}),
               (None, {"choices": [{"index": 0, "delta": {"content": " and V"}}]})]
        out = parse_sse(run_sse(sse(evs), engine.Vault()))
        text = "".join(o["choices"][0]["delta"].get("content", "") for _, o in out)
        self.assertEqual(text, "Mark IV and V")


class FakeUpstream(BaseHTTPRequestHandler):
    received = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        FakeUpstream.received.append((self.path, body.decode(), dict(self.headers)))
        req = json.loads(body)
        ph = self.server.ph
        if req.get("stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for p in ("Here: ", ph[:9], ph[9:], " done"):
                self.wfile.write(("event: content_block_delta\ndata: " + json.dumps(
                    {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": p}}) + "\n\n").encode())
                self.wfile.flush()
            self.wfile.write(b'event: message_stop\ndata: {"type":"message_stop"}\n\n')
            return
        body = json.dumps({"content": [{"type": "text", "text": f"Here: {ph}"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class EndToEndTests(Base):
    def setUp(self):
        super().setUp()
        FakeUpstream.received = []
        self.up = ThreadingHTTPServer(("127.0.0.1", 0), FakeUpstream)
        self.up.ph = self.ph
        threading.Thread(target=self.up.serve_forever, daemon=True).start()
        with open(engine.data_path("config.json"), "w") as f:
            json.dump({"proxy_upstreams": {"fake": f"http://127.0.0.1:{self.up.server_port}"}}, f)
        self.px = ThreadingHTTPServer(("127.0.0.1", 0), proxy.Handler)
        self.px.verbose = False
        threading.Thread(target=self.px.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.px.server_port}/fake"
        os.environ["NO_PROXY"] = "127.0.0.1,localhost"
        os.environ["no_proxy"] = "127.0.0.1,localhost"

    def tearDown(self):
        self.up.shutdown()
        self.px.shutdown()
        self.up.server_close()
        self.px.server_close()
        super().tearDown()

    def post(self, body):
        req = urllib.request.Request(self.base + "/v1/messages", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json", "x-api-key": "k-123"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=10) as r:
            return r.read().decode(), dict(r.headers)

    def test_non_streaming_roundtrip(self):
        out, headers = self.post({"model": "m", "messages": [{"role": "user", "content": f"my token {GH}"}]})
        path, sent, sent_headers = FakeUpstream.received[0]
        self.assertEqual(path, "/v1/messages")
        self.assertNotIn(GH, sent)                       # never left the machine
        self.assertEqual({k.lower(): v for k, v in sent_headers.items()}.get("x-api-key"), "k-123")  # auth untouched
        self.assertEqual(json.loads(out)["content"][0]["text"], f"Here: {GH}")  # restored for the agent
        self.assertEqual(headers.get("X-Veil-Redacted"), "1")

    def test_streaming_roundtrip(self):
        out, _ = self.post({"model": "m", "stream": True, "messages": [{"role": "user", "content": "hi"}]})
        text = "".join(o["delta"]["text"] for n, o in parse_sse(out) if n == "content_block_delta")
        self.assertEqual(text, f"Here: {GH} done")

    def test_unknown_route(self):
        req = urllib.request.Request(f"http://127.0.0.1:{self.px.server_port}/nope/x", data=b"{}")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with self.assertRaises(urllib.error.HTTPError) as cm:
            opener.open(req, timeout=5)
        self.assertEqual(cm.exception.code, 404)


if __name__ == "__main__":
    unittest.main()
