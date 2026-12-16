#!/usr/bin/env python3
"""Fake OpenAI-compatible endpoint for streaming probes.

- request with response_format (plan/JSON calls): instant minimal object
- stream:false: sleeps 2.4s, then one complete JSON reply
- stream:true: SSE chunks STREAMTOKEN1/2/3-end at +0.4/+1.2/+2.0s

Run: python3 scripts/fake_llm.py   (listens on 127.0.0.1:11499)
"""
import json, time
from http.server import BaseHTTPRequestHandler, HTTPServer

CHUNKS = ["STREAMTOKEN1 ", "STREAMTOKEN2 ", "STREAMTOKEN3-end"]
DELAYS = [0.4, 0.8, 0.8]

def chunk_json(delta, finish=None):
    return json.dumps({"id": "chatcmpl-fake", "model": "fake",
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 3}}).encode()

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n) or b"{}")
        if body.get("response_format"):
            payload = json.dumps({"steps": []}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if not body.get("stream"):
            time.sleep(2.4)
            payload = json.dumps({
                "model": "fake",
                "choices": [{"finish_reason": "stop",
                             "message": {"role": "assistant",
                                         "content": "".join(CHUNKS)}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 3}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        for i, (c, d) in enumerate(zip(CHUNKS, DELAYS)):
            time.sleep(d)
            fin = "stop" if i == len(CHUNKS) - 1 else None
            self.wfile.write(b"data: " + chunk_json({"content": c}, fin) + b"\n\n")
            self.wfile.flush()
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()

if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 11499), H).serve_forever()
