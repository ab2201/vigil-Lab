"""A model client that answers from a script, for tests without a model."""

import json
from typing import Callable, Dict, List

from vigil_eval.client import Completion, TokenLogprob


def tokens_for(text: str, logprob: float = -0.05) -> List[TokenLogprob]:
    """Split text into 4-character tokens, each with the same log-probability."""
    return [TokenLogprob(text[i : i + 4], logprob) for i in range(0, len(text), 4)]


class FakeClient:
    model = "fake-model"

    def __init__(self, answer: Callable[[List[Dict[str, str]], float, int], Dict], with_logprobs: bool = True):
        self.answer = answer
        self.with_logprobs = with_logprobs
        self.calls = []

    def complete(self, messages, schema, temperature, seed):
        self.calls.append((temperature, seed))
        payload = self.answer(messages, temperature, seed)
        text = payload if isinstance(payload, str) else json.dumps(payload)
        return Completion(
            text=text,
            latency_s=0.5,
            tokens_in=900,
            tokens_out=120,
            logprobs=tokens_for(text) if self.with_logprobs else None,
        )

    def model_info(self):
        return {"backend": "fake", "model": self.model, "digest": "sha256:fake"}
