"""The triage decision the model must return, and the golden-set label it is scored against.

The model answers in JSON that must match ``DECISION_SCHEMA``. An answer that fails the
schema is scored as wrong; it is never repaired, so a model that drifts off the format
shows up in the numbers instead of being hidden by a lenient parser.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

VERDICTS = ("malicious", "suspicious", "benign")
# Malicious and suspicious both keep an alert open for a person; benign closes it.
POSITIVE_VERDICTS = frozenset({"malicious", "suspicious"})
SEVERITIES = ("info", "low", "medium", "high", "critical")
_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")

DECISION_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "verdict",
        "severity",
        "mitre_techniques",
        "confidence",
        "evidence",
        "reasoning",
    ],
    "properties": {
        "verdict": {"type": "string", "enum": list(VERDICTS)},
        "severity": {"type": "string", "enum": list(SEVERITIES)},
        "mitre_techniques": {
            "type": "array",
            "items": {"type": "string", "pattern": _TECHNIQUE.pattern},
        },
        "confidence": {"type": "integer", "minimum": 0, "maximum": 100},
        "evidence": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["field", "value"],
                "properties": {
                    "field": {"type": "string"},
                    "value": {"type": "string"},
                },
            },
        },
        "reasoning": {"type": "string"},
    },
}


@dataclass
class Evidence:
    field: str
    value: str


@dataclass
class Decision:
    verdict: str
    severity: str
    mitre_techniques: List[str]
    confidence: int
    evidence: List[Evidence]
    reasoning: str

    @property
    def is_positive(self) -> bool:
        return self.verdict in POSITIVE_VERDICTS

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict,
            "severity": self.severity,
            "mitre_techniques": list(self.mitre_techniques),
            "confidence": self.confidence,
            "evidence": [{"field": e.field, "value": e.value} for e in self.evidence],
            "reasoning": self.reasoning,
        }


@dataclass
class Label:
    verdict: str
    severity: str
    mitre: List[str] = field(default_factory=list)

    @property
    def is_positive(self) -> bool:
        return self.verdict in POSITIVE_VERDICTS


def parse_decision(text: str) -> Tuple[Optional[Decision], List[str]]:
    """The decision in ``text``, or None and the reasons it does not match the schema."""
    try:
        raw = json.loads(text)
    except (TypeError, ValueError) as exc:
        return None, [f"not JSON: {exc}"]
    if not isinstance(raw, dict):
        return None, ["top level is not an object"]

    errors: List[str] = []
    required = DECISION_SCHEMA["required"]
    for key in required:
        if key not in raw:
            errors.append(f"missing {key}")
    for key in raw:
        if key not in DECISION_SCHEMA["properties"]:
            errors.append(f"unexpected field {key}")
    if errors:
        return None, errors

    if raw["verdict"] not in VERDICTS:
        errors.append(f"verdict {raw['verdict']!r} not one of {VERDICTS}")
    if raw["severity"] not in SEVERITIES:
        errors.append(f"severity {raw['severity']!r} not one of {SEVERITIES}")
    techniques = raw["mitre_techniques"]
    if not isinstance(techniques, list) or not all(
        isinstance(t, str) and _TECHNIQUE.match(t) for t in techniques
    ):
        errors.append("mitre_techniques must be a list of ids like T1059 or T1059.001")
    confidence = raw["confidence"]
    if (
        isinstance(confidence, bool)
        or not isinstance(confidence, int)
        or not 0 <= confidence <= 100
    ):
        errors.append("confidence must be a whole number from 0 to 100")
    evidence = raw["evidence"]
    if not isinstance(evidence, list) or not all(
        isinstance(e, dict)
        and set(e) == {"field", "value"}
        and isinstance(e["field"], str)
        and isinstance(e["value"], str)
        for e in evidence
    ):
        errors.append("evidence must be a list of {field, value} strings")
    if not isinstance(raw["reasoning"], str):
        errors.append("reasoning must be a string")
    if errors:
        return None, errors

    return (
        Decision(
            verdict=raw["verdict"],
            severity=raw["severity"],
            mitre_techniques=list(techniques),
            confidence=confidence,
            evidence=[Evidence(e["field"], e["value"]) for e in evidence],
            reasoning=raw["reasoning"],
        ),
        [],
    )


def parse_label(raw: Dict[str, Any]) -> Label:
    """A golden-set label; raises ValueError naming what is wrong."""
    verdict = raw.get("verdict")
    severity = raw.get("severity")
    mitre = raw.get("mitre") or []
    if verdict not in VERDICTS:
        raise ValueError(f"label verdict {verdict!r} not one of {VERDICTS}")
    if severity not in SEVERITIES:
        raise ValueError(f"label severity {severity!r} not one of {SEVERITIES}")
    if not isinstance(mitre, list) or not all(
        isinstance(t, str) and _TECHNIQUE.match(t) for t in mitre
    ):
        raise ValueError("label mitre must be a list of technique ids")
    return Label(verdict=verdict, severity=severity, mitre=list(mitre))
