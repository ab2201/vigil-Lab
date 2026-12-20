"""The two HTTP clients against a local stand-in server."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from vigil_eval.client import OllamaClient, OpenAICompatibleClient

ANSWER = json.dumps({"verdict": "benign", "severity": "low", "mitre_techniques": [], "confidence": 80, "evidence": [], "reasoning": "x"})


class Handler(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *args):
        pass

    def _send(self, body):
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/api/tags":
            self._send({"models": [{"name": "qwen2.5:7b", "digest": "abc123"}]})
        else:
            self._send({"version": "0.13.0"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Handler.seen.append((self.path, body, self.headers.get("Authorization")))
        if self.path == "/api/chat":
            self._send({"message": {"content": ANSWER}, "prompt_eval_count": 10, "eval_count": 5,
                        "logprobs": [{"token": ANSWER[:20], "logprob": -0.1}, {"token": ANSWER[20:], "logprob": -0.2}]})
        else:
            self._send({"choices": [{"message": {"content": ANSWER}, "logprobs": {"content": [{"token": ANSWER, "logprob": -0.3}]}}],
                        "usage": {"prompt_tokens": 11, "completion_tokens": 6}})


@pytest.fixture
def server():
    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    Handler.seen.clear()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


def test_ollama_client(server):
    client = OllamaClient("qwen2.5:7b", server)
    out = client.complete([{"role": "user", "content": "hi"}], {"type": "object", "properties": {"n": {"type": "integer", "minimum": 0}}}, 0.0, 42)
    assert out.text == ANSWER and out.tokens_in == 10 and len(out.logprobs) == 2
    path, body, _ = Handler.seen[-1]
    assert path == "/api/chat" and body["options"] == {"temperature": 0.0, "seed": 42}
    assert "minimum" not in json.dumps(body["format"])
    assert client.model_info()["digest"] == "abc123"
    assert "think" not in body  # unset leaves the model's default


def test_ollama_provider_think_and_timeout(server):
    from vigil_eval import providers

    entry = {"fast": {"kind": "ollama", "base_url": server, "think": False, "timeout": 900}}
    client = providers.build("fast", "muse-glimmer", providers.load(None) | entry)
    assert client.timeout == 900.0
    client.complete([{"role": "user", "content": "hi"}], {"type": "object"}, 0.0, 1)
    assert Handler.seen[-1][1]["think"] is False


def test_openai_client_respects_provider_switches(server, monkeypatch):
    monkeypatch.setenv("TEST_KEY", "secret")
    client = OpenAICompatibleClient("m", server + "/v1", api_key_env="TEST_KEY", send_logprobs=False, send_seed=False, provider="claude")
    out = client.complete([{"role": "user", "content": "hi"}], {"type": "object"}, 0.0, 42)
    assert out.text == ANSWER and out.tokens_out == 6
    path, body, auth = Handler.seen[-1]
    assert path == "/v1/chat/completions" and auth == "Bearer secret"
    assert "seed" not in body and "logprobs" not in body
    assert body["response_format"]["json_schema"]["strict"] is True
