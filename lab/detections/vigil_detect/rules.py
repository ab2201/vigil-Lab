"""The rule files in git: where they live, how they are named, and what each one says.

A detection named ``<name>`` is four files under ``lab/detections``:

- ``rules/<name>.yml``: the Sigma rule, the source of truth;
- ``wazuh/<name>.xml``: its Wazuh copy, written by ``convert`` (or by hand, see README);
- ``tests/<name>/should_match.jsonl``: events the rule must catch (known-bad);
- ``tests/<name>/should_not_match.jsonl``: events it must leave alone (known-good).

An optional ``tests/<name>/live.yml`` holds a harmless command for ``live-test``.

Two fields beside the standard Sigma ones drive deployment:

- ``status`` (standard Sigma): ``experimental`` or ``test`` deploys in **shadow**,
  ``stable`` deploys **live**, ``deprecated`` is not deployed;
- ``wazuh_rule_id`` (ours): the first Wazuh rule id the copy uses. Ids are multiples
  of 10 in ``RULE_IDS`` and a rule may use up to 10 consecutive ids.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from . import DETECTIONS

RULES_DIR = DETECTIONS / "rules"
WAZUH_DIR = DETECTIONS / "wazuh"
TESTS_DIR = DETECTIONS / "tests"
BENIGN_DIR = TESTS_DIR / "_benign"
LOGSOURCES = DETECTIONS / "logsources.yml"

# Wazuh keeps 100000-120000 for local rules. 100100-100199 belongs to the lab's own tuning
# rules on the manager (local_rules_soc.xml), so converted rules take 100200-109990;
# 110000 and up is left for hand-written XML.
RULE_IDS = range(100200, 110000, 10)
IDS_PER_RULE = 10
NAME = re.compile(r"^[a-z0-9][a-z0-9_]{2,63}$")

SHADOW_STATUSES = {"experimental", "test"}
LIVE_STATUSES = {"stable"}


@dataclass
class Detection:
    name: str
    path: Path
    text: str
    doc: Dict[str, Any]
    should_match: List[Dict[str, Any]] = field(default_factory=list)
    should_not_match: List[Dict[str, Any]] = field(default_factory=list)
    live: Optional[Dict[str, Any]] = None

    @property
    def status(self) -> str:
        return str(self.doc.get("status") or "experimental").lower()

    @property
    def stage(self) -> str:
        """shadow, live or off: what deploying this rule does."""
        if self.status in LIVE_STATUSES:
            return "live"
        if self.status in SHADOW_STATUSES:
            return "shadow"
        return "off"

    @property
    def rule_id(self) -> Optional[int]:
        value = self.doc.get("wazuh_rule_id")
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    @property
    def xml_path(self) -> Path:
        return WAZUH_DIR / f"{self.name}.xml"

    @property
    def tests_dir(self) -> Path:
        return TESTS_DIR / self.name

    @property
    def logsource(self) -> Dict[str, Any]:
        value = self.doc.get("logsource")
        return value if isinstance(value, dict) else {}


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    """One JSON object per line; blank lines and lines starting with // are skipped."""
    if not path.exists():
        return []
    events: List[Dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{number}: not JSON ({exc.msg})") from None
        if not isinstance(value, dict):
            raise ValueError(f"{path}:{number}: each line must be one JSON object")
        events.append(value)
    return events


def write_jsonl(path: Path, events: List[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in events), encoding="utf-8")


def load(path: Path) -> Detection:
    text = path.read_text(encoding="utf-8")
    doc = yaml.safe_load(text)
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: not one YAML mapping")
    name = path.stem
    det = Detection(name=name, path=path, text=text, doc=doc)
    det.should_match = read_jsonl(det.tests_dir / "should_match.jsonl")
    det.should_not_match = read_jsonl(det.tests_dir / "should_not_match.jsonl")
    live = det.tests_dir / "live.yml"
    if live.exists():
        value = yaml.safe_load(live.read_text(encoding="utf-8"))
        det.live = value if isinstance(value, dict) else {}
    return det


def load_all(names: Optional[List[str]] = None) -> List[Detection]:
    paths = sorted(RULES_DIR.glob("*.yml"))
    if names:
        wanted = set(names)
        paths = [p for p in paths if p.stem in wanted]
        missing = wanted - {p.stem for p in paths}
        if missing:
            raise ValueError(f"no rule named {', '.join(sorted(missing))} in {RULES_DIR}")
    return [load(p) for p in paths]


def logsources() -> Dict[str, Any]:
    return yaml.safe_load(LOGSOURCES.read_text(encoding="utf-8"))


def benign_events(det: Detection) -> List[Dict[str, Any]]:
    """The shared known-good corpus for this rule's logsource: tests/_benign/<product>_<category or service>.jsonl."""
    src = det.logsource
    kind = src.get("category") or src.get("service")
    if not src.get("product") or not kind:
        return []
    return read_jsonl(BENIGN_DIR / f"{src['product']}_{kind}.jsonl")


def next_free_id(detections: List[Detection]) -> int:
    used = {d.rule_id for d in detections if d.rule_id is not None}
    for candidate in RULE_IDS:
        if candidate not in used:
            return candidate
    raise ValueError("no free Wazuh rule id left in the converted range")
