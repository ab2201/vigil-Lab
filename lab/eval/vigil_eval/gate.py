"""Pass or fail a run against fixed thresholds and, optionally, against a previous run.

Fixed thresholds come from gate.json. The defaults are the old lab's baseline
(qwen2.5:7b, prompt v4: 88% MITRE, 62% severity, about 8.6 s per alert) plus floors for
recall and schema validity. With ``baseline`` set, a drop in recall or a rise in the
calibrated score's ECE beyond the allowed slack also fails: that is what blocks a
regression in CI.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_GATE: Dict[str, Any] = {
    "mitre_min": 0.88,
    "severity_exact_over": 0.62,
    "latency_p50_max_s": 8.6,
    "recall_min": 0.90,
    "schema_valid_min": 0.95,
    "regression": {"recall_drop_max": 0.02, "calibrated_ece_rise_max": 0.05},
}


def load(path: Optional[Path]) -> Dict[str, Any]:
    gate = json.loads(json.dumps(DEFAULT_GATE))
    if path is not None:
        gate.update({k: v for k, v in json.loads(Path(path).read_text(encoding="utf-8")).items() if not k.startswith("_")})
    return gate


def check(summary: Dict[str, Any], gate: Dict[str, Any], baseline: Optional[Dict[str, Any]] = None) -> List[str]:
    """The failures, as sentences; an empty list passes."""
    m = summary["metrics"]
    failures: List[str] = []

    def floor(key: str, metric: str, label: str, strict: bool = False) -> None:
        limit = gate.get(key)
        value = m.get(metric)
        if limit is None:
            return
        if value is None or (value <= limit if strict else value < limit):
            shown = "n/a" if value is None else f"{value:.3f}"
            word = "over" if strict else "at least"
            failures.append(f"{label} {shown} must be {word} {limit}")

    floor("mitre_min", "mitre", "MITRE match")
    floor("severity_exact_over", "severity_exact", "Severity exact", strict=True)
    floor("recall_min", "recall", "Recall")
    floor("schema_valid_min", "schema_valid", "Schema-valid share")
    latency_max = gate.get("latency_p50_max_s")
    if latency_max is not None and (m.get("latency_p50_s") is None or m["latency_p50_s"] > latency_max):
        failures.append(f"Latency p50 {m.get('latency_p50_s')} s must be at most {latency_max} s")

    if baseline:
        slack = gate.get("regression") or {}
        old_recall = baseline["metrics"].get("recall")
        if old_recall is not None and m.get("recall") is not None:
            if old_recall - m["recall"] > slack.get("recall_drop_max", 0.0):
                failures.append(f"Recall fell from {old_recall:.3f} to {m['recall']:.3f}")
        old_ece = baseline["calibration"]["calibrated"]["ece"]
        new_ece = summary["calibration"]["calibrated"]["ece"]
        if new_ece - old_ece > slack.get("calibrated_ece_rise_max", 0.0):
            failures.append(f"Calibrated ECE rose from {old_ece:.3f} to {new_ece:.3f}")
    return failures
