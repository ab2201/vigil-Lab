r"""Windows event values as Wazuh really matches them: with JSON escapes left in.

On a live manager, every ``win.eventdata`` value still carries JSON escaping when rules
see it: ``C:\Users`` is ``C:\\Users`` and ``"x"`` is ``\"x\"``. (Checked on 4.14.6: all
19,765 values with a backslash in one lab's alerts looked like this.) ``win.system``
fields used in rules hold no backslashes, so only ``win.eventdata`` matters here.

Sigma rules and the test events in ``tests/`` are written in plain Windows text. This
module is the one place that translates:

- ``live`` turns a plain event into what the live manager matches (used for logtest);
- ``plain`` turns an event copied from a real alert back into plain text;
- ``text`` and ``regex`` turn a Sigma value or regex into one for the escaped form.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Tuple

FIELD_PREFIX = "win.eventdata."

# One escaped backslash or quote.
_PAIR = r'\\[\\"]'


class CannotEscape(ValueError):
    """The regex uses something that cannot be translated; the message says what."""


# --- events ----------------------------------------------------------------------------


def _map_eventdata(event: Dict[str, Any], change: Callable[[str], str]) -> Dict[str, Any]:
    win = event.get("win")
    data = win.get("eventdata") if isinstance(win, dict) else None
    if not isinstance(data, dict):
        return event
    new = {k: change(v) if isinstance(v, str) else v for k, v in data.items()}
    return {**event, "win": {**win, "eventdata": new}}


def live(event: Dict[str, Any]) -> Dict[str, Any]:
    return _map_eventdata(event, lambda v: v.replace("\\", "\\\\").replace('"', '\\"'))


def plain(event: Dict[str, Any]) -> Dict[str, Any]:
    """Undo ``live`` on an event that has it; leave an event already in plain text alone."""
    values: List[str] = []
    _map_eventdata(event, lambda v: values.append(v) or v)
    # Escaped text holds backslashes and quotes only as whole pairs. Plain text with a
    # path in it never does, so every value has to agree before anything is changed.
    if not all(re.fullmatch(rf'(?:{_PAIR}|[^\\"])*', v) for v in values):
        return event
    return _map_eventdata(event, lambda v: re.sub(r'\\([\\"])', r"\1", v))


# --- patterns --------------------------------------------------------------------------


def text(ch: str) -> str:
    """The regex for one literal character of a Sigma value, or "" if it needs no change."""
    return {"\\": r"\\\\", '"': r"\\\""}.get(ch, "")


def _read_class(pattern: str, start: int) -> Tuple[List[str], bool, int]:
    """The items of the ``[...]`` at ``start``, whether it is negated, and where it ends."""
    i = start + 1
    negated = pattern[i : i + 1] == "^"
    i += negated
    items: List[str] = []
    while i < len(pattern):
        if pattern[i] == "]" and items:
            return items, negated, i + 1
        if pattern.startswith("[:", i):
            raise CannotEscape("POSIX classes like [:alpha:] are not supported")
        size = 2 if pattern[i] == "\\" else 1
        if pattern[i : i + 2] in ("\\x", "\\u", "\\N", "\\p", "\\P", "\\c", "\\0"):
            raise CannotEscape(f"write the character itself instead of {pattern[i : i + 2]}...")
        items.append(pattern[i : i + size])
        i += size
    raise CannotEscape("a [ is never closed")


def _class(items: List[str], negated: bool) -> Tuple[str, bool, bool]:
    """A class without ``\\`` and ``"``, and whether it matched each of those."""
    if any(i in (r"\S", r"\W", r"\D") for i in items):
        raise CannotEscape(r"\S, \W and \D inside [...] are not supported")
    body = "".join(items)
    original = re.compile(f"[{'^' if negated else ''}{body}]")
    slash, quote = bool(original.match("\\")), bool(original.match('"'))
    if negated:
        return rf'[^{body}\\"]', slash, quote
    # Take \ and " out by hand; a range that spans them cannot be cut simply.
    kept = [i for i in items if i not in ("\\\\", '"', '\\"')]
    rest = "".join(kept)
    if rest and (re.match(f"[{rest}]", "\\") or re.match(f"[{rest}]", '"')):
        raise CannotEscape(f"the range in [{body}] covers a backslash or a quote")
    return f"[{rest}]" if rest else "", slash, quote


def regex(pattern: str) -> str:
    """Rewrite a regex meant for plain text so it matches the escaped form of that text."""
    out: List[str] = []
    i = 0
    while i < len(pattern):
        ch, two = pattern[i], pattern[i : i + 2]
        if ch == "[":
            items, negated, end = _read_class(pattern, i)
            rest, slash, quote = _class(items, negated)
            same = pattern[i:end]
        elif ch == "." or two in (r"\S", r"\W", r"\D"):
            end = i + (1 if ch == "." else 2)
            rest = r"[^\\\n]" if ch == "." else rf'[^{two.lower()}\\"]'
            slash = quote = True
            same = pattern[i:end]
        elif two in ("\\\\", '\\"') or ch == '"':
            end = i + (1 if ch == '"' else 2)
            atom = text("\\" if two == "\\\\" else '"')
            repeated = pattern[end : end + 1] in ("*", "+", "?", "{")
            out.append(f"(?:{atom})" if repeated else atom)
            i = end
            continue
        elif ch == "\\":
            if two in ("\\x", "\\u", "\\N", "\\p", "\\P", "\\c", "\\0", "\\Q"):
                raise CannotEscape(f"write the character itself instead of {two}...")
            out.append(two)
            i += 2
            continue
        else:
            out.append(ch)
            i += 1
            continue
        run = pattern[end : end + 1] in ("*", "+")
        if not (slash or quote) or (slash and quote and run):
            out.append(same)  # never meets a pair, or runs over whole pairs anyway
        else:
            pairs = [p for p, wanted in ((r"\\\\", slash), (r"\\\"", quote)) if wanted]
            out.append("(?:" + "|".join(pairs + ([rest] if rest else [])) + ")")
        i = end
    return "".join(out)
