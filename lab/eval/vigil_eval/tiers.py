"""Route each decision to a trust tier from its calibrated score.

Tiers:
- auto_close_candidate: predicted benign, on an alert type whose auto-close is switched on
  in the policy, with a calibrated score at or above that type's threshold. Vigil still
  records it; a person reviews a random sample.
- escalate: predicted malicious or suspicious at high or critical severity.
- human: everything else, including any answer that failed the schema.

Auto-close starts switched off for every alert type. ``suggest_auto_close`` says which
types have earned it on the golden set: enough examples, and every one it would have
closed was truly benign at the target rate. A person turns a type on in the policy file;
the harness never does.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .schema import POSITIVE_VERDICTS

AUTO_CLOSE = "auto_close_candidate"
ESCALATE = "escalate"
HUMAN = "human"


@dataclass
class Policy:
    # alert_type -> minimum calibrated score to auto-close a benign verdict
    auto_close: Dict[str, float] = field(default_factory=dict)
    escalate_severities: List[str] = field(default_factory=lambda: ["high", "critical"])

    @classmethod
    def load(cls, path: Optional[Path]) -> "Policy":
        if path is None:
            return cls()
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            auto_close={str(k): float(v) for k, v in (raw.get("auto_close") or {}).items()},
            escalate_severities=list(raw.get("escalate_severities") or ["high", "critical"]),
        )


def route(decision: Optional[Dict[str, Any]], score: float, alert_type: str, policy: Policy) -> str:
    if decision is None:
        return HUMAN
    positive = decision["verdict"] in POSITIVE_VERDICTS
    if positive and decision["severity"] in policy.escalate_severities:
        return ESCALATE
    threshold = policy.auto_close.get(alert_type)
    if not positive and threshold is not None and score >= threshold:
        return AUTO_CLOSE
    return HUMAN


def suggest_auto_close(
    scored: Sequence[Dict[str, Any]],
    min_examples: int = 30,
    target_precision: float = 0.98,
) -> Dict[str, Dict[str, Any]]:
    """Per alert type: the lowest threshold whose auto-closes would all have been right often enough.

    ``scored`` items carry ``alert_type``, ``label``, ``primary.decision`` and
    ``calibrated_score``. Only items predicted benign can be auto-closed.
    """
    out: Dict[str, Dict[str, Any]] = {}
    types = sorted({s["alert_type"] for s in scored})
    for alert_type in types:
        closable = [
            s
            for s in scored
            if s["alert_type"] == alert_type
            and s["primary"].get("decision") is not None
            and s["primary"]["decision"]["verdict"] not in POSITIVE_VERDICTS
        ]
        if len(closable) < min_examples:
            out[alert_type] = {
                "suggested_threshold": None,
                "reason": f"{len(closable)} benign predictions; need {min_examples}",
            }
            continue
        best = None
        for threshold in sorted({round(s["calibrated_score"], 3) for s in closable}):
            kept = [s for s in closable if s["calibrated_score"] >= threshold]
            if len(kept) < min_examples:
                break
            truly_benign = sum(1 for s in kept if s["label"]["verdict"] not in POSITIVE_VERDICTS)
            if truly_benign / len(kept) >= target_precision:
                best = {"suggested_threshold": threshold, "would_close": len(kept), "precision": truly_benign / len(kept)}
                break
        out[alert_type] = best or {
            "suggested_threshold": None,
            "reason": f"no threshold reaches {target_precision:.0%} precision on {min_examples}+ alerts",
        }
    return out
