"""Named model providers, read from a JSON file, so any of them can be the model under test or the judge.

A provider entry:

    "gemini": {"kind": "openai", "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
               "api_key_env": "GEMINI_API_KEY", "send_logprobs": false, "send_seed": true}

``kind`` is ``ollama`` (Ollama's native API) or ``openai`` (any OpenAI-compatible chat
completions endpoint: Bifrost, OpenAI, Anthropic's compatibility layer, Gemini's, xAI's).
API keys are read from the named environment variable, never from the file.
The model id is passed separately (``--model``), so one provider serves many models.

Optional on any entry: ``timeout`` (seconds per call, default 300; a large model
running mostly on CPU needs more). Optional on an ``ollama`` entry: ``think``
(true, false, or a level such as "low"), sent as Ollama's ``think`` field. Vigil's
triage sends reasoning off to Ollama, so set ``"think": false`` to score a
reasoning model the way Vigil will call it; leave it out to use the model's default.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .client import ModelClient, OllamaClient, OpenAICompatibleClient

DEFAULT_PROVIDERS: Dict[str, Dict[str, Any]] = {
    "ollama": {"kind": "ollama", "base_url": "http://127.0.0.1:11434"},
}


def load(path: Path | None) -> Dict[str, Dict[str, Any]]:
    providers = dict(DEFAULT_PROVIDERS)
    if path is not None:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        for name, entry in raw.items():
            if name.startswith("_"):
                continue  # comments
            providers[name] = entry
    return providers


def build(name: str, model: str, providers: Dict[str, Dict[str, Any]], timeout: float = 300) -> ModelClient:
    if name not in providers:
        raise ValueError(f"unknown provider {name!r}; known: {', '.join(sorted(providers))}")
    entry = providers[name]
    kind = entry.get("kind")
    timeout = float(entry.get("timeout", timeout))
    if kind == "ollama":
        return OllamaClient(
            model=model,
            base_url=entry.get("base_url", "http://127.0.0.1:11434"),
            timeout=timeout,
            think=entry.get("think"),
        )
    if kind == "openai":
        if not entry.get("base_url"):
            raise ValueError(f"provider {name!r} needs a base_url")
        return OpenAICompatibleClient(
            model=model,
            base_url=entry["base_url"],
            api_key_env=entry.get("api_key_env", "EVAL_API_KEY"),
            timeout=timeout,
            send_logprobs=bool(entry.get("send_logprobs", True)),
            send_seed=bool(entry.get("send_seed", True)),
            provider=name,
        )
    raise ValueError(f"provider {name!r}: kind must be 'ollama' or 'openai', not {kind!r}")
