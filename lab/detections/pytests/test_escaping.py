import random
import re

import pytest

from vigil_detect import convert, escaping, rules


def esc(value):
    return value.replace("\\", "\\\\").replace('"', '\\"')


PATTERNS = [
    r"\\a\\b",
    r'^[^,]*\s"?\\\\[^\\?.]',
    r"^[^,]*\\(?:a|b\\n)\\",
    r'[^"]*"',
    r"^[^\\]*\\a",
    r"a.b",
    r"^.{3}$",
    r"^.+\\b",
    r'["n]\\',
    r"[\\/]a+",
    r'^"[^"]+"\s',
    r"\\{2}a",
    r"^\\?a",
    r"(?:\\\\)+a",
    r"a\S\s",
    r"^\W?a",
    r"[^a]b",
    r"[^\s]n",
    r"\\\.\\",
    r"n[]\\]",
]


@pytest.mark.parametrize("pattern", PATTERNS)
def test_rewritten_regex_agrees_with_the_original_on_plain_text(pattern):
    old, new = re.compile(pattern), re.compile(escaping.regex(pattern))
    rng = random.Random(7)
    hits = 0
    for _ in range(6000):
        value = "".join(rng.choice('\\\\\\"ab n,?./') for _ in range(rng.randint(0, 9)))
        assert bool(old.search(value)) == bool(new.search(esc(value))), value
        hits += bool(old.search(value))
    assert hits  # otherwise the comparison proves nothing


def test_the_starter_rules_match_both_folders_and_shares_as_a_live_manager_sees_them():
    det = next(d for d in rules.load_all() if d.name == "rundll32_proxy_execution")
    xml = convert.to_wazuh(det)
    for event in det.should_match:
        data = escaping.live(event)["win"]["eventdata"]
        blocks = [
            re.findall(r'<field name="win\.eventdata\.(\w+)" type="pcre2"( negate="yes")?>(.*?)</field>', b)
            for b in xml.split("<rule ")[1:]
        ]
        assert any(all(bool(re.search(p, data.get(f, ""))) != bool(neg) for f, neg, p in b) for b in blocks)


@pytest.mark.parametrize("pattern", [r"[ -~]a", r"\x5c", r"[\x22]", r"[\S]"])
def test_a_regex_that_cannot_be_translated_is_refused(pattern):
    with pytest.raises(escaping.CannotEscape):
        escaping.regex(pattern)


def test_live_and_plain_undo_each_other():
    event = {
        "win": {
            "system": {"eventID": "1", "message": "C:\\x"},
            "eventdata": {"image": "C:\\a.exe", "commandLine": '"C:\\a.exe" \\\\host\\share', "n": 3},
        }
    }
    live = escaping.live(event)
    assert live["win"]["eventdata"]["image"] == "C:\\\\a.exe"
    assert live["win"]["system"] == event["win"]["system"]
    assert escaping.plain(live) == event
    assert escaping.plain(event) == event


def test_every_test_event_is_plain_text():
    for det in rules.load_all():
        for event in det.should_match + det.should_not_match:
            assert escaping.plain(event) == event
