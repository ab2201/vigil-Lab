"""Model clients: Ollama's native API, or any OpenAI-compatible endpoint (Bifrost, a hosted API).

Standard library only, so the harness runs anywhere Python 3.12 does. Each call returns
the text, the token log-probabilities when the server gives them, token counts, and the
wall-clock latency.
"""

from __future__ import annotations

import json
import os
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Protocol


@dataclass
class TokenLogprob:
    token: str
    logprob: float


@dataclass
class Completion:
    text: str
    latency_s: float
    tokens_in: Optional[int] = None
    tokens_out: Optional[int] = None
    logprobs: Optional[List[TokenLogprob]] = None
    raw: Dict[str, Any] = field(default_factory=dict)


class ModelClient(Protocol):
    model: str

    def complete(
        self,
        messages: List[Dict[str, str]],
        schema: Dict[str, Any],
        temperature: float,
        seed: int,
    ) -> Completion: ...

    def model_info(self) -> Dict[str, Any]: ...


# Keywords some providers' structured-output modes refuse. The harness validates the
# answer against the full schema itself, so dropping them on the wire loses nothing.
_WIRE_DROP = frozenset({"pattern", "minimum", "maximum"})


def wire_schema(schema: Any) -> Any:
    """The schema as sent to a model: the same shape, without the keywords in _WIRE_DROP."""
    if isinstance(schema, dict):
        return {k: wire_schema(v) for k, v in schema.items() if k not in _WIRE_DROP}
    if isinstance(schema, list):
        return [wire_schema(v) for v in schema]
    return schema


def _post(url: str, payload: Dict[str, Any], headers: Dict[str, str], timeout: float) -> Dict[str, Any]:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310 - operator-set URL
        return json.loads(response.read().decode("utf-8"))


def _get(url: str, headers: Dict[str, str], timeout: float) -> Dict[str, Any]:
    request = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310 - operator-set URL
        return json.loads(response.read().decode("utf-8"))


class OllamaClient:
    """Ollama's /api/chat: ``format`` takes the JSON schema; ``logprobs`` where the server supports it."""

    def __init__(
        self,
        model: str,
        base_url: str = "http://127.0.0.1:11434",
        timeout: float = 300,
        think: Any = None,
    ):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.think = think  # None leaves Ollama's per-model default
        self.headers: Dict[str, str] = {}
        token = os.environ.get("OLLAMA_PROXY_TOKEN")
        if token:  # a reverse proxy in front of Ollama that checks a bearer token
            self.headers["Authorization"] = f"Bearer {token}"

    def complete(self, messages, schema, temperature, seed) -> Completion:
        payload = {
            "model": self.model,
            "messages": messages,
            "format": wire_schema(schema),
            "stream": False,
            "logprobs": True,
            "options": {"temperature": temperature, "seed": seed},
        }
        if self.think is not None:
            payload["think"] = self.think
        started = time.perf_counter()
        body = _post(f"{self.base_url}/api/chat", payload, self.headers, self.timeout)
        latency = time.perf_counter() - started
        logprobs = None
        if isinstance(body.get("logprobs"), list):
            logprobs = [
                TokenLogprob(str(t.get("token", "")), float(t["logprob"]))
                for t in body["logprobs"]
                if isinstance(t, dict) and "logprob" in t
            ] or None
        return Completion(
            text=(body.get("message") or {}).get("content", ""),
            latency_s=latency,
            tokens_in=body.get("prompt_eval_count"),
            tokens_out=body.get("eval_count"),
            logprobs=logprobs,
            raw={k: v for k, v in body.items() if k not in ("message", "logprobs")},
        )

    def model_info(self) -> Dict[str, Any]:
        info: Dict[str, Any] = {"backend": "ollama", "model": self.model}
        try:
            tags = _get(f"{self.base_url}/api/tags", self.headers, 30)
            for entry in tags.get("models", []):
                if entry.get("name") == self.model or entry.get("model") == self.model:
                    info["digest"] = entry.get("digest")
                    info["details"] = entry.get("details")
        except OSError as exc:
            info["digest_error"] = str(exc)
        try:
            version = _get(f"{self.base_url}/api/version", self.headers, 30)
            info["server_version"] = version.get("version")
        except OSError:
            pass
        return info


class OpenAICompatibleClient:
    """POST {base_url}/chat/completions with a json_schema response format and logprobs."""

    def __init__(
        self,
        model: str,
        base_url: str,
        api_key_env: str = "EVAL_API_KEY",
        timeout: float = 300,
        send_logprobs: bool = True,
        send_seed: bool = True,
        provider: str = "openai-compatible",
    ):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.send_logprobs = send_logprobs
        self.send_seed = send_seed
        self.provider = provider
        self.headers: Dict[str, str] = {}
        key = os.environ.get(api_key_env)
        if key:
            self.headers["Authorization"] = f"Bearer {key}"

    def complete(self, messages, schema, temperature, seed) -> Completion:
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "decision", "schema": wire_schema(schema), "strict": True},
            },
        }
        if self.send_seed:
            payload["seed"] = seed
        if self.send_logprobs:
            payload["logprobs"] = True
        started = time.perf_counter()
        body = _post(f"{self.base_url}/chat/completions", payload, self.headers, self.timeout)
        latency = time.perf_counter() - started
        choice = (body.get("choices") or [{}])[0]
        logprobs = None
        content = (choice.get("logprobs") or {}).get("content")
        if isinstance(content, list):
            logprobs = [
                TokenLogprob(str(t.get("token", "")), float(t["logprob"]))
                for t in content
                if isinstance(t, dict) and "logprob" in t
            ] or None
        usage = body.get("usage") or {}
        return Completion(
            text=(choice.get("message") or {}).get("content") or "",
            latency_s=latency,
            tokens_in=usage.get("prompt_tokens"),
            tokens_out=usage.get("completion_tokens"),
            logprobs=logprobs,
            raw={"id": body.get("id"), "model": body.get("model")},
        )

    def model_info(self) -> Dict[str, Any]:
        return {
            "backend": "openai-compatible",
            "provider": self.provider,
            "model": self.model,
            "base_url_host": _host(self.base_url),
        }


def _host(url: str) -> str:
    return urllib.parse.urlparse(url).hostname or ""
