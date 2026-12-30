"""Every check CI runs on the rules, and the true/false positive counts it reports.

For each detection:

1. **Files**: a valid name, a ``wazuh_rule_id``, and at least one known-bad and one
   known-good test event.
2. **Vigil's Sigma lint** (``core.detections.engineering.lint.lint_rule``): structure,
   ATT&CK tag, and no host, address or account baked into the rule.
3. **Conversion**: the committed ``wazuh/<name>.xml`` is exactly what the converter
   writes today (so the reviewed XML is the deployed XML), unless it is hand-written.
4. **Wazuh XML**: Vigil's XML reader and linter on each ``<rule>``, ids in range, no
   id used twice across the repo.
5. **Sigma replay** with Vigil's evaluator (``core.detections.replay``) on every test
   event and on the shared known-good corpus (``tests/_benign``).
6. **Wazuh logtest** (when a sandbox is given): the real Wazuh engine on the same events.
   An event counts as caught only when it *ends* on this rule, because Wazuh raises one
   alert per event. When a stock Wazuh rule with a level above 0 wins a known-bad event,
   Wazuh still alerts, just not with our rule: that is counted as "covered by stock" and
   reported, not failed. Losing an event to another of our rules, or to nothing, is a miss.

Counts per engine: TP (known-bad caught), FN (known-bad missed), FP (known-good or
corpus event caught), TN. A rule passes when every blocking check passes, FN is 0 and
FP is 0 in every engine that ran.
"""

from __future__ import annotations

import copy
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

import yaml

from core.detections import wazuh_xml
from core.detections.engineering.lint import lint_rule
from core.detections.lint import lint_wazuh
from core.detections.replay import replay_sigma

from . import convert, escaping
from .rules import NAME, RULE_IDS, Detection, benign_events


@dataclass
class Check:
    name: str
    passed: Optional[bool]
    blocking: bool = True
    detail: str = ""


@dataclass
class Counts:
    tp: int = 0
    fn: int = 0
    fp: int = 0
    tn: int = 0
    covered: int = 0
    misses: List[str] = field(default_factory=list)
    false_hits: List[str] = field(default_factory=list)
    covered_by: List[str] = field(default_factory=list)
    # One entry per event, for `test`: kind (bad, good, everyday), verdict, event, note.
    outcomes: List[Dict[str, str]] = field(default_factory=list)

    def note(self, kind: str, verdict: str, event: Dict[str, Any], note: str = "") -> None:
        self.outcomes.append({"kind": kind, "verdict": verdict, "event": _describe(event), "note": note})

    @property
    def passed(self) -> bool:
        return self.fn == 0 and self.fp == 0


@dataclass
class Result:
    name: str
    stage: str
    ids: str
    checks: List[Check] = field(default_factory=list)
    engines: Dict[str, Counts] = field(default_factory=dict)

    @property
    def passed(self) -> bool:
        return all(c.passed is not False for c in self.checks if c.blocking) and all(
            c.passed for c in self.engines.values()
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "stage": self.stage,
            "wazuh_ids": self.ids,
            "passed": self.passed,
            "checks": [asdict(c) for c in self.checks],
            "engines": {k: {**asdict(v), "passed": v.passed} for k, v in self.engines.items()},
        }


def _describe(event: Dict[str, Any]) -> str:
    data = (event.get("win") or {}).get("eventdata") or {}
    text = data.get("commandLine") or data.get("scriptBlockText") or data.get("image")
    return str(text or json.dumps(event, sort_keys=True))[:160]


def _replay_doc(det: Detection) -> str:
    """The rule as Vigil's replay should read it: fields renamed to Wazuh's when the
    logsource is mapped, the rule as written otherwise (hand-written logsources)."""
    try:
        return yaml.safe_dump(convert.sigma_with_wazuh_fields(copy.deepcopy(det.doc)), sort_keys=False)
    except convert.Unsupported:
        return det.text


def sigma_matches(det: Detection, event: Dict[str, Any]) -> bool:
    return bool(replay_sigma(_replay_doc(det), [event])["matched"])


def _good_events(det: Detection, corpus: List[Dict[str, Any]]) -> List[Any]:
    return [("good", e) for e in det.should_not_match] + [("everyday", e) for e in corpus]


def sigma_counts(det: Detection, corpus: List[Dict[str, Any]]) -> Counts:
    rule = _replay_doc(det)
    counts = Counts()
    for event in det.should_match:
        result = replay_sigma(rule, [event])
        if result["matched"]:
            counts.tp += 1
            counts.note("bad", "caught", event)
        else:
            counts.fn += 1
            counts.misses.append(f"{_describe(event)} ({result.get('reason')})")
            counts.note("bad", "missed", event, str(result.get("reason") or ""))
    for kind, event in _good_events(det, corpus):
        if replay_sigma(rule, [event])["matched"]:
            counts.fp += 1
            counts.false_hits.append(_describe(event))
            counts.note(kind, "false_alarm", event)
        else:
            counts.tn += 1
            counts.note(kind, "quiet", event)
    return counts


def logtest_counts(det: Detection, ids: List[str], corpus: List[Dict[str, Any]], api: Any) -> Counts:
    counts = Counts()
    bad = api.logtest(det.should_match)
    good_events = _good_events(det, corpus)
    good = api.logtest([event for _, event in good_events])
    for event, out in zip(det.should_match, bad):
        if out["id"] in ids:
            counts.tp += 1
            counts.note("bad", "caught", event)
        elif out["id"] and (out.get("level") or 0) > 0 and "vigil_detections" not in out.get("groups", []):
            # Wazuh already alerts on this event with a stock rule, which wins it, so ours
            # never fires on it. Not a gap in coverage, but worth knowing: report, don't fail.
            counts.covered += 1
            stock = f"stock rule {out['id']}, level {out['level']}: {out['description']}"
            counts.covered_by.append(f"{_describe(event)} ({stock})")
            counts.note("bad", "covered", event, stock)
        else:
            counts.fn += 1
            ended = f"ended on rule {out['id']} ({out['description']})" if out["id"] else "no rule matched"
            counts.misses.append(f"{_describe(event)} ({ended})")
            counts.note("bad", "missed", event, ended)
    for (kind, event), out in zip(good_events, good):
        if out["id"] in ids:
            counts.fp += 1
            counts.false_hits.append(_describe(event))
            counts.note(kind, "false_alarm", event)
        else:
            counts.tn += 1
            counts.note(kind, "quiet", event)
    return counts


def _xml_rules(text: str) -> List[Any]:
    return wazuh_xml.parse_all(text)


def live_index(det: Detection) -> Optional[int]:
    """Which should_match event the live test command causes."""

    def arguments(line: str) -> str:
        # Quotes, spacing and the program's path differ between what you type and what Windows logs.
        return " ".join(re.sub("[\"']", "", line).split()[1:])

    for n, event in enumerate(det.should_match):
        logged = str(((event.get("win") or {}).get("eventdata") or {}).get("commandLine") or "")
        if arguments(logged) == arguments(str((det.live or {}).get("command") or "")):
            return n
    return None


def live_problem(det: Detection, all_dets: List[Detection]) -> str:
    """Why tests/<name>/live.yml is unusable, or "". Its command must also be a known-bad
    event, so every engine that tests the rule has already shown the command fires it."""
    live = det.live or {}
    missing = [k for k in ("command", "marker", "harmless") if not isinstance(live.get(k), str) or not live[k]]
    if missing:
        return f"live.yml needs text for {', '.join(missing)}"
    if any(c in live["marker"] for c in "*?\\"):
        return "live.yml marker must not contain * ? or a backslash"
    if live["marker"] not in live["command"]:
        return "live.yml marker must be part of the command"

    for other in all_dets:
        if other.name != det.name and live["marker"] in str((other.live or {}).get("command") or ""):
            return f"live.yml marker also appears in {other.name}'s command, so their alerts would mix"
    if live_index(det) is None:
        return "add the event it causes to should_match.jsonl"
    return ""


def check_one(det: Detection, all_dets: List[Detection], api: Any = None) -> Result:
    checks: List[Check] = []
    checks.append(
        Check(
            "File name is lower_snake_case",
            bool(NAME.match(det.name)),
            True,
            "" if NAME.match(det.name) else "Use 3-64 characters: a-z, 0-9, _",
        )
    )
    if det.rule_id is None or det.rule_id not in RULE_IDS:
        checks.append(
            Check(
                "wazuh_rule_id is set and in range",
                False,
                True,
                "An integer, a multiple of 10, from 100200 to 109990",
            )
        )
    else:
        checks.append(Check("wazuh_rule_id is set and in range", True))
    checks.append(
        Check(
            "Has known-bad test events",
            bool(det.should_match),
            True,
            f"{len(det.should_match)} in tests/{det.name}/should_match.jsonl",
        )
    )
    checks.append(
        Check(
            "Has known-good test events",
            bool(det.should_not_match),
            True,
            f"{len(det.should_not_match)} in tests/{det.name}/should_not_match.jsonl",
        )
    )

    copied = sum(escaping.plain(e) != e for e in det.should_match + det.should_not_match)
    checks.append(
        Check(
            "Test events are plain Windows text",
            not copied,
            True,
            f"{copied} still have an alert's doubled backslashes: add them with `try --event FILE --add-to {det.name}`"
            if copied
            else "",
        )
    )

    if det.live is not None:
        problem = live_problem(det, all_dets)
        checks.append(Check("Live test command is one of the known-bad events", not problem, True, problem))

    vigil = lint_rule(det.text)
    for c in vigil["checks"]:
        checks.append(Check(f"Vigil lint: {c['name']}", c["passed"], c["blocking"], c.get("detail") or ""))

    committed = det.xml_path.read_text(encoding="utf-8") if det.xml_path.exists() else None
    hand_written = convert.is_hand_written(committed)
    expected: Optional[str] = None
    if det.stage == "off":
        checks.append(Check("Not deployed (status deprecated)", None, False))
    elif hand_written:
        checks.append(Check("Wazuh XML is hand-written (conversion skipped)", None, False))
    else:
        try:
            expected = convert.to_wazuh(det)
            checks.append(Check("Converts to Wazuh XML", True))
        except convert.Unsupported as exc:
            checks.append(
                Check(
                    "Converts to Wazuh XML",
                    False,
                    True,
                    f"{exc}. Simplify the rule, or hand-write wazuh/{det.name}.xml",
                )
            )
        if expected is not None:
            same = committed == expected
            checks.append(
                Check(
                    "Committed Wazuh XML is up to date",
                    same,
                    True,
                    "" if same else "Run: python -m vigil_detect convert",
                )
            )

    ids: List[str] = []
    xml_text = committed if hand_written else (expected or committed)
    if xml_text and det.stage != "off":
        try:
            found = _xml_rules(xml_text)
        except wazuh_xml.NotARule as exc:
            found = []
            checks.append(Check("Wazuh XML parses", False, True, str(exc)))
        problems = []
        for element, _groups in found:
            rid = wazuh_xml.rule_id(element)
            ids.append(rid or "")
            if wazuh_xml.custom_id(rid) is None:
                problems.append(f"rule id {rid} is outside 100000-120000")
            # Vigil's linter reads one rule at a time.
            import xml.etree.ElementTree as ET  # nosec B405: our own generated XML

            single = f"<group name=\"x,\">{ET.tostring(element, encoding='unicode')}</group>"
            linted = lint_wazuh(single)
            if not linted.get("passed"):
                problems.append(f"rule {rid}: {linted.get('rewrite_guidance') or linted.get('error')}")
        checks.append(
            Check("Wazuh XML passes Vigil's lint", not problems and bool(found), True, "; ".join(problems))
        )

    taken: Dict[int, str] = {}
    for other in all_dets:
        if other.name == det.name:
            continue
        used = convert.ids_used(other) or ([] if other.rule_id is None else [other.rule_id])
        for i in used:
            taken[i] = other.name
    clash = sorted({taken[int(i)] for i in ids if i.isdigit() and int(i) in taken})
    checks.append(
        Check(
            "Wazuh ids not used by another rule",
            not clash,
            True,
            f"also used by {', '.join(clash)}" if clash else "",
        )
    )

    result = Result(
        det.name, det.stage, f"{ids[0]}-{ids[-1]}" if len(ids) > 1 else (ids[0] if ids else "-"), checks
    )
    corpus = benign_events(det)
    result.engines["sigma_replay"] = sigma_counts(det, corpus)
    if api is not None and ids and det.stage != "off":
        counts = result.engines["wazuh_logtest"] = logtest_counts(det, ids, corpus, api)
        n = live_index(det) if det.live else None
        if n is not None:
            # If a stock rule won this event, a live test could never show our rule working.
            ours = counts.outcomes[n]["verdict"] == "caught"
            checks.append(
                Check(
                    "Live test command fires this rule, not a stock one", ours, True, counts.outcomes[n]["note"]
                )
            )
    return result


def check_all(
    dets: List[Detection], all_dets: Optional[List[Detection]] = None, api: Any = None
) -> List[Result]:
    everything = all_dets if all_dets is not None else dets
    return [check_one(d, everything, api) for d in dets]


def markdown(results: List[Result], engines_ran: List[str]) -> str:
    lines = ["## Detection checks", ""]
    lines.append(
        "TP = known-bad events caught, FN = known-bad missed, FP = known-good (or shared "
        "corpus) events caught. A rule passes with FN 0 and FP 0 in every engine."
    )
    lines.append("")
    lines.append(
        "In Wazuh logtest, a known-bad event that a stock Wazuh rule already alerts on is "
        "counted apart (+N covered by stock): Wazuh raises one alert per event, so ours "
        "does not fire on it."
    )
    lines.append("")
    header = (
        "| Rule | Stage | Wazuh ids | " + " | ".join(f"{e} TP/FN/FP" for e in engines_ran) + " | Result |"
    )
    lines.append(header)
    lines.append("|" + "---|" * (4 + len(engines_ran)))
    for r in results:
        cells = []
        for e in engines_ran:
            c = r.engines.get(e)
            cell = f"{c.tp}/{c.fn}/{c.fp}" if c else "not run"
            if c and c.covered:
                cell += f" (+{c.covered} covered by stock)"
            cells.append(cell)
        lines.append(
            f"| `{r.name}` | {r.stage} | {r.ids} | "
            + " | ".join(cells)
            + f" | {'pass' if r.passed else '**FAIL**'} |"
        )
    for r in results:
        failed = [c for c in r.checks if c.passed is False]
        notes = [c for c in r.checks if c.passed is None]
        detail = []
        for c in failed:
            detail.append(f"- {'❌' if c.blocking else '⚠️'} {c.name}{': ' + c.detail if c.detail else ''}")
        for engine, c in r.engines.items():
            for m in c.misses:
                detail.append(f"- ❌ {engine} missed: `{m}`")
            for h in c.false_hits:
                detail.append(f"- ❌ {engine} false positive: `{h}`")
            for h in c.covered_by:
                detail.append(f"- ℹ️ {engine} already alerted by Wazuh: `{h}`")
        for c in notes:
            detail.append(f"- ℹ️ {c.name}")
        if detail:
            lines += ["", f"### `{r.name}`", *detail]
    return "\n".join(lines) + "\n"
