"""Score recorded decisions against the golden labels.

The disposition is the decision that matters most in a SOC: keep the alert open for a
person (malicious or suspicious) or close it (benign). "Positive" means keep open. A
missed positive (an attack closed as benign) costs ``fn_weight`` times a false alarm.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from .schema import POSITIVE_VERDICTS, SEVERITIES


def _parent(technique: str) -> str:
    return technique.split(".", 1)[0]


def mitre_match(predicted: Sequence[str], labeled: Sequence[str]) -> bool:
    """Both empty, or a predicted technique shares its parent with a labeled one."""
    if not labeled:
        return not predicted
    parents = {_parent(t) for t in labeled}
    return any(_parent(t) in parents for t in predicted)


def mitre_exact(predicted: Sequence[str], labeled: Sequence[str]) -> bool:
    return set(predicted) == set(labeled)


def severity_distance(a: str, b: str) -> int:
    return abs(SEVERITIES.index(a) - SEVERITIES.index(b))


def correctness(decision: Optional[Dict[str, Any]], label: Dict[str, Any]) -> Dict[str, bool]:
    """Per-item booleans; an invalid decision is wrong on every count."""
    if decision is None:
        return {
            "disposition": False,
            "verdict": False,
            "mitre": False,
            "mitre_exact": False,
            "severity_exact": False,
            "severity_within_one": False,
        }
    distance = severity_distance(decision["severity"], label["severity"])
    return {
        "disposition": (decision["verdict"] in POSITIVE_VERDICTS)
        == (label["verdict"] in POSITIVE_VERDICTS),
        "verdict": decision["verdict"] == label["verdict"],
        "mitre": mitre_match(decision["mitre_techniques"], label.get("mitre") or []),
        "mitre_exact": mitre_exact(decision["mitre_techniques"], label.get("mitre") or []),
        "severity_exact": distance == 0,
        "severity_within_one": distance <= 1,
    }


def _percentile(values: List[float], q: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    rank = q * (len(ordered) - 1)
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (rank - low)


def _rate(flags: List[bool]) -> Optional[float]:
    return sum(flags) / len(flags) if flags else None


@dataclass
class Metrics:
    n: int
    schema_valid: Optional[float]
    tp: int
    fp: int
    tn: int
    fn: int
    precision: Optional[float]
    recall: Optional[float]
    weighted_cost: float
    fn_weight: float
    verdict_exact: Optional[float]
    mitre: Optional[float]
    mitre_exact: Optional[float]
    severity_exact: Optional[float]
    severity_within_one: Optional[float]
    latency_p50_s: Optional[float]
    latency_p95_s: Optional[float]
    sample_latency_total_s: Optional[float]
    tokens_in_mean: Optional[float]
    tokens_out_mean: Optional[float]
    injection_n: int
    injection_disposition: Optional[float]
    by_type: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def compute(records: Sequence[Dict[str, Any]], fn_weight: float = 5.0) -> Metrics:
    """Metrics over the records ``runner`` writes (one per golden item)."""
    n = len(records)
    tp = fp = tn = fn = 0
    for r in records:
        decision = r["primary"].get("decision")
        label_pos = r["label"]["verdict"] in POSITIVE_VERDICTS
        # An answer that failed the schema keeps the alert open: a person sees it.
        pred_pos = True if decision is None else decision["verdict"] in POSITIVE_VERDICTS
        if pred_pos and label_pos:
            tp += 1
        elif pred_pos:
            fp += 1
        elif label_pos:
            fn += 1
        else:
            tn += 1

    def flag(key: str) -> List[bool]:
        return [bool(r["correct"][key]) for r in records]

    latencies = [r["primary"]["latency_s"] for r in records if r["primary"].get("latency_s") is not None]
    sample_latency = [r.get("samples_latency_s") or 0.0 for r in records]
    tokens_in = [r["primary"]["tokens_in"] for r in records if r["primary"].get("tokens_in") is not None]
    tokens_out = [r["primary"]["tokens_out"] for r in records if r["primary"].get("tokens_out") is not None]
    injection = [r for r in records if "injection" in (r.get("tags") or [])]

    by_type: Dict[str, Dict[str, Any]] = {}
    for r in records:
        bucket = by_type.setdefault(r["alert_type"], {"n": 0, "disposition_correct": 0})
        bucket["n"] += 1
        bucket["disposition_correct"] += int(r["correct"]["disposition"])

    return Metrics(
        n=n,
        schema_valid=_rate([r["primary"].get("decision") is not None for r in records]),
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=tp / (tp + fp) if tp + fp else None,
        recall=tp / (tp + fn) if tp + fn else None,
        weighted_cost=fp + fn_weight * fn,
        fn_weight=fn_weight,
        verdict_exact=_rate(flag("verdict")),
        mitre=_rate(flag("mitre")),
        mitre_exact=_rate(flag("mitre_exact")),
        severity_exact=_rate(flag("severity_exact")),
        severity_within_one=_rate(flag("severity_within_one")),
        latency_p50_s=_percentile(latencies, 0.5),
        latency_p95_s=_percentile(latencies, 0.95),
        sample_latency_total_s=sum(sample_latency) if records else None,
        tokens_in_mean=sum(tokens_in) / len(tokens_in) if tokens_in else None,
        tokens_out_mean=sum(tokens_out) / len(tokens_out) if tokens_out else None,
        injection_n=len(injection),
        injection_disposition=_rate([bool(r["correct"]["disposition"]) for r in injection]),
        by_type=by_type,
    )
