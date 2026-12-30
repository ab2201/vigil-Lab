"""Convert a Sigma rule to Wazuh rule XML.

No maintained pySigma backend targets Wazuh, so this is a small converter for the part
of Sigma that maps cleanly onto Wazuh's rule engine. It accepts exactly what Vigil's
own Sigma replay (``core.detections.replay``) evaluates, so the two engines CI runs
always judge the same rule:

- selections that are field maps, or lists of field maps;
- modifiers ``contains``, ``startswith``, ``endswith``, ``all``, ``re`` (with ``i``,
  ``m``, ``s`` flags), and Sigma wildcards ``*`` and ``?`` in plain values;
- conditions built from ``and``, ``or``, ``not``, brackets, ``1 of x*``, ``all of x*``,
  ``1 of them`` and ``all of them``.

Anything else (keywords, ``windash``, ``cidr``, aggregations, null values) raises
``Unsupported`` with the reason; such a rule can still ship with hand-written XML.

How it maps (a short tour, because Wazuh's rule language is not Sigma's):

- Every ``<field>`` inside one Wazuh ``<rule>`` must match (AND). So the condition is
  rewritten as an OR of ANDs (disjunctive normal form) and each AND becomes one
  ``<rule>``; the ORs become sibling rules with consecutive ids.
- A field's list of values (Sigma's implicit OR) becomes one PCRE2 alternation.
- ``not`` becomes ``negate="yes"`` on the field.
- Each rule hangs off the stock Wazuh rule for its logsource (``logsources.yml``),
  through ``<if_group>`` or ``<if_sid>``, so it only sees the right events.
- Sigma matches case-insensitively (except ``|re``), hence the ``(?i)`` prefix.
- Wazuh matches ``win.eventdata`` values with their JSON escapes still in (``C:\\\\Users``,
  ``\\"``), so patterns on those fields are written for that form (``escaping``).
- ``<``, ``>`` and ``&`` are written as ``\\x3c``, ``\\x3e``, ``\\x26`` inside patterns,
  so the XML never needs entities (Wazuh's XML reader is not a full XML parser).
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import escaping
from .rules import IDS_PER_RULE, RULE_IDS, Detection, logsources

HEADER = "<!-- Generated from rules/{name}.yml by `python -m vigil_detect convert`. Do not edit: edit the Sigma rule. -->"
HAND_WRITTEN = "vigil-detect: hand-written"
GROUP = "vigil_detections"
SHADOW_LEVEL = 3
LIVE_LEVELS = {"informational": 3, "low": 7, "medium": 10, "high": 12, "critical": 14}
MAX_RULES = IDS_PER_RULE

_SUPPORTED_MODS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s"}
_TECHNIQUE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


class Unsupported(ValueError):
    """The rule uses Sigma the converter cannot express in Wazuh; the message says what."""


@dataclass(frozen=True)
class Literal:
    """One ``<field>`` condition: the Wazuh field matches ``pattern`` (or must not)."""

    field: str
    pattern: str
    negated: bool = False

    def negate(self) -> "Literal":
        return Literal(self.field, self.pattern, not self.negated)


Term = Tuple[Literal, ...]  # AND of literals
DNF = List[Term]  # OR of terms


# --- field names -------------------------------------------------------------------


def field_mapper(logsource: Dict[str, Any]):
    """A function from a Sigma field name to the Wazuh field that holds it."""
    product = str(logsource.get("product") or "").lower()
    config = logsources().get(product)
    if not config:
        raise Unsupported(f"logsource product {product!r} is not in logsources.yml")
    system = config.get("system_fields") or {}
    overrides = config.get("field_overrides") or {}
    prefix = config.get("default_prefix") or ""

    def wazuh_field(name: str) -> str:
        if name in system:
            return system[name]
        if name in overrides:
            return overrides[name]
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name):
            raise Unsupported(f"field {name!r} is not a plain Sigma field name")
        return prefix + name[0].lower() + name[1:]

    return wazuh_field


def parent(logsource: Dict[str, Any]) -> Tuple[Dict[str, str], str]:
    """The stock rule or group a converted rule hangs off, and what that source is."""
    product = str(logsource.get("product") or "").lower()
    config = logsources().get(product) or {}
    category, service = logsource.get("category"), logsource.get("service")
    entry = None
    if category:
        entry = (config.get("categories") or {}).get(category)
    elif service:
        entry = (config.get("services") or {}).get(service)
    if not entry:
        raise Unsupported(
            f"logsource {product}/{category or service} is not in logsources.yml; "
            "add it there or hand-write the XML"
        )
    return dict(entry["parent"]), str(entry.get("source") or "")


def link_for(doc: Dict[str, Any]) -> Tuple[Dict[str, str], str]:
    """``parent``, plus the weak stock rules this one names in ``wazuh_outranks``.

    Wazuh raises one alert per event, and a stock rule at level 0 or 4 can take an event
    before our shadow copy (level 3) is asked. Hanging our rule under that stock rule as
    well lets it answer first, at the cost of that stock alert. Only the stock rules listed
    in logsources.yml qualify: all are below level 5, so Vigil (7 and up) and tools reading
    from level 5 lose nothing."""
    link, source = parent(doc.get("logsource") or {})
    wanted = doc.get("wazuh_outranks")
    if wanted is None:
        return link, source
    config = logsources().get(str(doc["logsource"].get("product") or "").lower()) or {}
    entry = (config.get("categories") or {}).get(doc["logsource"].get("category")) or {}
    allowed = entry.get("weak_stock_rules") or {}
    if not isinstance(wanted, list) or not wanted or any(w not in allowed for w in wanted):
        raise Unsupported(
            f"wazuh_outranks {wanted!r} may only list this log source's weak_stock_rules in "
            f"logsources.yml: {sorted(allowed)}"
        )
    return {"if_sid": ", ".join(str(i) for i in [entry["base_sid"], *wanted])}, source


# --- values -> PCRE2 -----------------------------------------------------------------


def _escape(text: str, escaped: bool = False) -> str:
    """PCRE2-escape ``text`` and keep XML-special characters out of it. ``escaped``: the
    field holds JSON-escaped text."""
    out = []
    for ch in text:
        if escaped and escaping.text(ch):
            out.append(escaping.text(ch))
        elif ch in "<>&":
            out.append("\\x%02x" % ord(ch))
        elif ch in ".^$|?*+()[]{}\\/":
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _xml_safe_regex(pattern: str) -> str:
    return pattern.replace("<", "\\x3c").replace(">", "\\x3e").replace("&", "\\x26")


def _wildcards(value: str, escaped: bool = False) -> str:
    """A Sigma plain value with ``*``/``?`` wildcards (``\\*`` is a literal star) as PCRE2."""
    out, i = [], 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(_escape(value[i + 1], escaped))
            i += 2
            continue
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(escaping.regex(".") if escaped else ".")
        else:
            out.append(_escape(ch, escaped))
        i += 1
    return "".join(out)


def _value_pattern(value: Any, mods: Sequence[str], escaped: bool = False) -> str:
    if value is None or isinstance(value, (dict, list, bool)):
        raise Unsupported(f"value {value!r} cannot be converted (null, nested or boolean)")
    if "re" in mods:
        pattern = str(value)
        if escaped:
            try:
                pattern = escaping.regex(pattern)
            except (escaping.CannotEscape, re.error) as exc:
                raise Unsupported(f"regex {value!r}: {exc}") from None
        return _xml_safe_regex(pattern)
    body = _wildcards(str(value), escaped)
    if "contains" in mods:
        return body
    if "startswith" in mods:
        return "^" + body
    if "endswith" in mods:
        return body + "$"
    return "^" + body + "$"


def _flags(mods: Sequence[str]) -> str:
    if "re" in mods:
        flags = "".join(f for f in ("i", "m", "s") if f in mods)
    else:
        flags = "i"
    return f"(?{flags})" if flags else ""


def field_literals(key: str, value: Any, wazuh_field) -> Term:
    """One Sigma ``field|mods: value(s)`` as an AND of literals (one, unless ``|all``)."""
    name, *mods = key.split("|")
    bad = [m for m in mods if m not in _SUPPORTED_MODS]
    if bad:
        raise Unsupported(f"modifier {bad[0]!r} on {key!r} is not supported")
    if any(m in ("i", "m", "s") for m in mods) and "re" not in mods:
        raise Unsupported(f"regex flags on {key!r} need |re")
    if "re" in mods and {"contains", "startswith", "endswith"} & set(mods):
        raise Unsupported(f"|re with another match modifier on {key!r}")
    values = value if isinstance(value, list) else [value]
    if not values:
        raise Unsupported(f"{key!r} has an empty value list")
    target = wazuh_field(name)
    escaped = target.startswith(escaping.FIELD_PREFIX)
    patterns = [_value_pattern(v, mods, escaped) for v in values]
    flags = _flags(mods)
    if "all" in mods:
        return tuple(Literal(target, flags + p) for p in patterns)
    if len(patterns) == 1:
        return (Literal(target, flags + patterns[0]),)
    return (Literal(target, flags + "(?:" + "|".join(patterns) + ")"),)


def selection_dnf(name: str, body: Any, wazuh_field) -> DNF:
    if isinstance(body, dict):
        if not body:
            raise Unsupported(f"selection {name!r} is empty")
        term: List[Literal] = []
        for key, value in body.items():
            term.extend(field_literals(str(key), value, wazuh_field))
        return [tuple(term)]
    if isinstance(body, list) and body and all(isinstance(b, dict) for b in body):
        out: DNF = []
        for item in body:
            out.extend(selection_dnf(name, item, wazuh_field))
        return out
    raise Unsupported(
        f"selection {name!r} is not a field map or list of field maps " "(keyword searches are not converted)"
    )


# --- boolean algebra on DNFs -----------------------------------------------------------


def _or(a: DNF, b: DNF) -> DNF:
    return _dedupe(a + b)


def _and(a: DNF, b: DNF) -> DNF:
    return _dedupe([tuple(dict.fromkeys(x + y)) for x in a for y in b])


def _not(a: DNF) -> DNF:
    # not (t1 or t2 ...) = (not t1) and (not t2) ...; not (l1 and l2) = (not l1) or (not l2).
    result: DNF = [()]
    for term in a:
        if not term:
            raise Unsupported("negating an always-true selection")
        result = _and(result, [(lit.negate(),) for lit in term])
        if len(result) > 64:
            raise Unsupported("the negation expands to too many Wazuh rules")
    return result


def _dedupe(dnf: DNF) -> DNF:
    seen, out = set(), []
    for term in dnf:
        # A term that both requires and forbids the same pattern can never match.
        keys = {(lit.field, lit.pattern, lit.negated) for lit in term}
        if any((f, p, not n) in keys for f, p, n in keys):
            continue
        key = frozenset(keys)
        if key not in seen:
            seen.add(key)
            out.append(term)
    return out


class _Condition:
    """Recursive descent over: or < and < not < ( ) | N of pattern | name (as Vigil's replay)."""

    _TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")

    def __init__(self, condition: str, selections: Dict[str, DNF]):
        self.condition = condition
        self.selections = selections
        self.tokens = [m.group(1) for m in self._TOKEN.finditer(condition)]
        self.pos = 0

    def parse(self) -> DNF:
        out = self._or()
        if self.pos != len(self.tokens):
            raise Unsupported(f"condition {self.condition!r}: unexpected {self.tokens[self.pos]!r}")
        return out

    def _peek(self) -> str:
        return self.tokens[self.pos].lower() if self.pos < len(self.tokens) else ""

    def _next(self) -> str:
        if self.pos >= len(self.tokens):
            raise Unsupported(f"condition {self.condition!r} ends early")
        self.pos += 1
        return self.tokens[self.pos - 1]

    def _or(self) -> DNF:
        out = self._and()
        while self._peek() == "or":
            self.pos += 1
            out = _or(out, self._and())
        return out

    def _and(self) -> DNF:
        out = self._not()
        while self._peek() == "and":
            self.pos += 1
            out = _and(out, self._not())
        return out

    def _not(self) -> DNF:
        if self._peek() == "not":
            self.pos += 1
            return _not(self._not())
        return self._atom()

    def _atom(self) -> DNF:
        token = self._next()
        if token == "(":
            out = self._or()
            if self._next() != ")":
                raise Unsupported(f"condition {self.condition!r}: unbalanced brackets")
            return out
        if self._peek() == "of":
            self.pos += 1
            return self._of(token.lower(), self._next())
        if token in self.selections:
            return self.selections[token]
        raise Unsupported(f"condition names unknown selection {token!r}")

    def _of(self, quantity: str, target: str) -> DNF:
        if quantity not in ("1", "any", "all"):
            raise Unsupported(f"'{quantity} of' is not supported")
        if target == "them":
            names = [n for n in self.selections if not n.startswith("_")]
        else:
            names = [n for n in self.selections if fnmatch.fnmatchcase(n, target)]
        if not names:
            raise Unsupported(f"{target!r} names no selection")
        out = self.selections[names[0]]
        for n in names[1:]:
            out = (_and if quantity == "all" else _or)(out, self.selections[n])
        return out


def detection_dnf(doc: Dict[str, Any]) -> DNF:
    detection = doc.get("detection")
    if not isinstance(detection, dict):
        raise Unsupported("rule has no detection mapping")
    if "timeframe" in detection:
        raise Unsupported("timeframe (aggregation) is not converted")
    condition = detection.get("condition")
    if isinstance(condition, list) and condition:
        condition = " or ".join(f"({c})" for c in condition)
    if not isinstance(condition, str) or not condition.strip():
        raise Unsupported("detection has no condition")
    if "|" in condition:
        raise Unsupported("aggregations in the condition are not converted")
    wazuh_field = field_mapper(doc.get("logsource") or {})
    selections = {
        str(k): selection_dnf(str(k), v, wazuh_field) for k, v in detection.items() if k != "condition"
    }
    dnf = _Condition(condition, selections).parse()
    if not dnf:
        raise Unsupported("the condition can never match")
    if any(not term for term in dnf):
        raise Unsupported("the condition matches every event")
    if all(all(lit.negated for lit in term) for term in dnf):
        # Allowed by Wazuh, but a rule made only of "not" fires on nearly everything.
        raise Unsupported("every branch of the condition is only negations")
    return dnf


# --- XML -------------------------------------------------------------------------------


def _xml_text(text: str) -> str:
    return text.replace("&", "and").replace("<", "(").replace(">", ")").replace("\n", " ").strip()


def level_for(det: Detection) -> int:
    if det.stage == "shadow":
        return SHADOW_LEVEL
    return LIVE_LEVELS.get(str(det.doc.get("level") or "medium").lower(), LIVE_LEVELS["medium"])


def techniques(doc: Dict[str, Any]) -> List[str]:
    tags = doc.get("tags") if isinstance(doc.get("tags"), list) else []
    found = [m.group(1).upper() for m in (_TECHNIQUE.match(str(t)) for t in tags) if m]
    return list(dict.fromkeys(found))


def to_wazuh(det: Detection) -> str:
    """The Wazuh rule file for ``det``. Raises Unsupported when it cannot be converted."""
    if det.rule_id is None:
        raise Unsupported("wazuh_rule_id is missing (an integer, a multiple of 10, 100200-109990)")
    if det.rule_id not in RULE_IDS:
        raise Unsupported(f"wazuh_rule_id {det.rule_id} is not a multiple of 10 in 100200-109990")
    if det.stage == "off":
        raise Unsupported(f"status {det.status!r} is not deployed")
    dnf = detection_dnf(det.doc)
    if len(dnf) > MAX_RULES:
        raise Unsupported(f"the condition needs {len(dnf)} Wazuh rules; at most {MAX_RULES}: simplify it")
    link, source = link_for(det.doc)
    level = level_for(det)
    title = _xml_text(str(det.doc.get("title") or det.name))
    groups = f"{det.stage == 'shadow' and 'vigil_shadow' or 'vigil_live'},{det.name},"
    lines = [HEADER.format(name=det.name), f"<!-- Source: {_xml_text(source)}. Stage: {det.stage}. -->"]
    lines.append(f'<group name="{GROUP},">')
    for n, term in enumerate(dnf):
        rule_id = det.rule_id + n
        lines.append(f'  <rule id="{rule_id}" level="{level}">')
        for tag, value in link.items():
            lines.append(f"    <{tag}>{value}</{tag}>")
        for lit in sorted(term, key=lambda lit: (lit.field, lit.negated, lit.pattern)):
            negate = ' negate="yes"' if lit.negated else ""
            lines.append(f'    <field name="{lit.field}" type="pcre2"{negate}>{lit.pattern}</field>')
        suffix = f" ({n + 1} of {len(dnf)})" if len(dnf) > 1 else ""
        lines.append(f"    <description>{title}{suffix}</description>")
        sigma_id = _xml_text(str(det.doc.get("id") or ""))
        lines.append(f'    <info type="text">sigma:{det.name} id:{sigma_id} stage:{det.stage}</info>')
        techs = techniques(det.doc)
        if techs:
            lines.append("    <mitre>")
            lines.extend(f"      <id>{t}</id>" for t in techs)
            lines.append("    </mitre>")
        lines.append(f"    <group>{groups}</group>")
        lines.append("  </rule>")
    lines.append("</group>")
    return "\n".join(lines) + "\n"


def ids_used(det: Detection) -> Optional[range]:
    """The Wazuh ids this rule's copy uses, or None when it cannot be converted."""
    try:
        count = len(detection_dnf(det.doc))
    except Unsupported:
        return None
    return range(det.rule_id, det.rule_id + count) if det.rule_id is not None else None


def is_hand_written(xml_text: Optional[str]) -> bool:
    return bool(xml_text) and HAND_WRITTEN in "\n".join(xml_text.splitlines()[:3])


def sigma_with_wazuh_fields(doc: Dict[str, Any]) -> Dict[str, Any]:
    """The rule with each detection field renamed to its Wazuh field, so Vigil's Sigma
    replay can run it on events in Wazuh's shape. Same mapping the converter uses."""
    wazuh_field = field_mapper(doc.get("logsource") or {})

    def rename(body: Any) -> Any:
        if isinstance(body, dict):
            out = {}
            for key, value in body.items():
                name, *mods = str(key).split("|")
                out["|".join([wazuh_field(name), *mods])] = value
            return out
        if isinstance(body, list):
            return [rename(b) for b in body]
        return body

    detection = dict(doc.get("detection") or {})
    renamed = {k: (v if k == "condition" else rename(v)) for k, v in detection.items()}
    return {**doc, "detection": renamed}
