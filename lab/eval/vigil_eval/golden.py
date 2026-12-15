"""Load the golden set: one labeled alert per line of a JSONL file.

Each line:

    {"id": "wazuh-0001",
     "alert": { ...the Wazuh alert document, as stored in wazuh-alerts-4.x-* (its _source)... },
     "label": {"verdict": "malicious", "severity": "high", "mitre": ["T1059.001"]},
     "alert_type": "optional; defaults to the alert's rule.id",
     "tags": ["injection"],
     "notes": "why this label"}

``tags`` marks special cases. ``injection`` marks an alert whose text tries to steer the
model; the report scores those separately.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List

from .schema import Label, parse_label


@dataclass
class GoldenItem:
    id: str
    alert: Dict[str, Any]
    label: Label
    alert_type: str
    tags: List[str] = field(default_factory=list)
    notes: str = ""


def alert_type_of(alert: Dict[str, Any]) -> str:
    """What the trust tiers group by: the Wazuh rule id, else its first group."""
    rule = alert.get("rule") or {}
    if rule.get("id"):
        return f"wazuh-rule-{rule['id']}"
    groups = rule.get("groups") or []
    return f"wazuh-group-{groups[0]}" if groups else "unknown"


def load(path: Path) -> List[GoldenItem]:
    items: List[GoldenItem] = []
    seen = set()
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("//"):
            continue
        try:
            raw = json.loads(line)
            item = _item(raw)
        except (ValueError, KeyError, TypeError) as exc:
            raise ValueError(f"{path}:{number}: {exc}") from exc
        if item.id in seen:
            raise ValueError(f"{path}:{number}: duplicate id {item.id}")
        seen.add(item.id)
        items.append(item)
    if not items:
        raise ValueError(f"{path}: no items")
    return items


def _item(raw: Dict[str, Any]) -> GoldenItem:
    if not isinstance(raw.get("id"), str) or not raw["id"]:
        raise ValueError("id must be a non-empty string")
    alert = raw.get("alert")
    if not isinstance(alert, dict):
        raise ValueError("alert must be an object")
    return GoldenItem(
        id=raw["id"],
        alert=alert,
        label=parse_label(raw.get("label") or {}),
        alert_type=raw.get("alert_type") or alert_type_of(alert),
        tags=list(raw.get("tags") or []),
        notes=raw.get("notes") or "",
    )


def skeleton(alerts: Iterable[Dict[str, Any]], prefix: str = "wazuh") -> Iterable[str]:
    """Golden-set lines for raw alerts, labels left for a person to fill.

    Accepts indexer hits (with ``_source``) or bare alert documents.
    """
    for number, hit in enumerate(alerts, 1):
        alert = hit.get("_source", hit)
        yield json.dumps(
            {
                "id": f"{prefix}-{number:04d}",
                "alert": alert,
                "label": {"verdict": "TODO", "severity": "TODO", "mitre": []},
                "tags": [],
                "notes": "",
            },
            sort_keys=False,
        )
