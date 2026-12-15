"""The signals a trust score is built from. None of them is the model's own stated confidence.

- agreement: of the extra samples drawn at a higher temperature, the share whose verdict
  matches the temperature-0 verdict. A model that answers the same way when nudged is
  more often right than one that flips.
- verdict_prob: the probability the model gave the tokens of its verdict word, from the
  token log-probabilities, when the server returns them.
- evidence_coverage: the share of cited evidence that exists in the alert with the value
  quoted. Evidence that does not exist is a sign of a made-up answer.

The model's self-reported confidence is recorded beside these, never mixed into them, so
the report can compare the two honestly.
"""

from __future__ import annotations

import math
from typing import Any, Dict, Iterable, List, Optional

from .client import TokenLogprob
from .schema import Decision, Evidence


def agreement(primary_verdict: str, sample_verdicts: Iterable[Optional[str]]) -> Optional[float]:
    """Share of samples agreeing with the primary verdict; a sample that failed the schema disagrees."""
    samples = list(sample_verdicts)
    if not samples:
        return None
    return sum(1 for v in samples if v == primary_verdict) / len(samples)


def resolve(alert: Dict[str, Any], path: str) -> Any:
    """The value at a dotted path, or None. Lists are searched element by element."""
    current: Any = alert
    for part in path.split("."):
        if isinstance(current, dict):
            if part not in current:
                return None
            current = current[part]
        elif isinstance(current, list):
            found = [c.get(part) for c in current if isinstance(c, dict) and part in c]
            if not found:
                return None
            current = found
        else:
            return None
    return current


def _contains(haystack: Any, needle: str) -> bool:
    if haystack is None:
        return False
    if isinstance(haystack, (list, tuple)):
        return any(_contains(h, needle) for h in haystack)
    text = str(haystack) if not isinstance(haystack, str) else haystack
    return needle.strip().lower() in text.lower()


def evidence_supported(alert: Dict[str, Any], item: Evidence) -> bool:
    value = resolve(alert, item.field)
    if value is None:
        return False
    if not item.value.strip():
        return True
    return _contains(value, item.value)


def evidence_coverage(alert: Dict[str, Any], decision: Decision) -> float:
    """Share of cited evidence that the alert supports; no evidence at all scores 0."""
    if not decision.evidence:
        return 0.0
    supported = sum(1 for e in decision.evidence if evidence_supported(alert, e))
    return supported / len(decision.evidence)


def verdict_prob(text: str, verdict: str, logprobs: Optional[List[TokenLogprob]]) -> Optional[float]:
    """Probability of the verdict word's tokens, located by character span in the output.

    The output is rebuilt from the tokens; the tokens overlapping the verdict value that
    follows the "verdict" key are multiplied together. None when the server gave no
    log-probabilities or the tokens do not rebuild the text.
    """
    if not logprobs:
        return None
    rebuilt = "".join(t.token for t in logprobs)
    key = rebuilt.find('"verdict"')
    if key < 0:
        return None
    start = rebuilt.find(verdict, key + len('"verdict"'))
    if start < 0:
        return None
    end = start + len(verdict)
    total = 0.0
    position = 0
    touched = False
    for token in logprobs:
        token_end = position + len(token.token)
        if token_end > start and position < end:
            total += token.logprob
            touched = True
        position = token_end
        if position >= end:
            break
    if not touched:
        return None
    return math.exp(total)


def features(
    alert: Dict[str, Any],
    decision: Decision,
    text: str,
    logprobs: Optional[List[TokenLogprob]],
    sample_verdicts: Iterable[Optional[str]],
) -> Dict[str, Optional[float]]:
    return {
        "agreement": agreement(decision.verdict, sample_verdicts),
        "verdict_prob": verdict_prob(text, decision.verdict, logprobs),
        "evidence_coverage": evidence_coverage(alert, decision),
    }
