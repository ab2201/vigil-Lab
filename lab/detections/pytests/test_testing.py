import argparse
import datetime as dt
import json

import pytest

from vigil_detect import __main__ as cli
from vigil_detect import checks, rules, shadow, testing

BAD = r"rundll32.exe C:\Users\Public\a.dll,Start"


def fired(command, **kw):
    event = testing.command_event(command, **kw)
    return [d.name for d in rules.load_all() if testing.applies(d, event) and checks.sigma_matches(d, event)]


def test_named_rule_lists_every_event(capsys):
    assert cli.main(["test", "rundll32_proxy_execution"]) == 0
    out = capsys.readouterr().out
    det = rules.load_all(["rundll32_proxy_execution"])[0]
    assert out.count("ok      caught: ") == len(det.should_match)
    assert out.count("ok      quiet: ") == len(det.should_not_match)


def test_a_miss_and_a_false_alarm_are_named():
    det = rules.load_all(["rundll32_proxy_execution"])[0]
    det.should_match.append(testing.command_event("rundll32.exe shell32.dll,Control_RunDLL"))
    det.should_not_match.append(testing.command_event(BAD))
    text = testing.describe_result(checks.check_one(det, rules.load_all()), verbose=False)
    assert "FAILED  not caught: rundll32.exe shell32.dll,Control_RunDLL" in text
    assert f"FAILED  false alarm: {BAD}" in text
    assert "  FAIL  " in text


def test_try_command_lines():
    assert fired(BAD) == ["rundll32_proxy_execution"]
    assert fired("rundll32 shell32.dll,Control_RunDLL") == []
    # Renamed, but the name inside the file gives it away.
    assert fired(r"C:\Users\Public\v.exe C:\Users\Public\a.dll,Start") == []
    assert fired(r"C:\Users\Public\v.exe C:\Users\Public\a.dll,Start", original="RUNDLL32.EXE") == [
        "rundll32_proxy_execution"
    ]


def test_rules_skip_events_of_another_type():
    det = rules.load_all(["rundll32_proxy_execution"])[0]
    event = testing.command_event(BAD)
    assert testing.applies(det, event)
    event["win"]["system"]["eventID"] = "5"
    assert not testing.applies(det, event)


def test_try_event_from_an_alert_and_save_it(tmp_path, monkeypatch, capsys):
    event = testing.command_event(BAD)
    event["win"]["system"]["computer"] = "REAL-PC"
    alert = tmp_path / "alert.json"
    alert.write_text(json.dumps({"_source": {"data": event}}))
    tests = tmp_path / "tests"
    monkeypatch.setattr(rules, "TESTS_DIR", tests)
    monkeypatch.setattr(rules, "DETECTIONS", tmp_path)
    args = ["try", "--event", str(alert), "--add-to", "rundll32_proxy_execution", "--expect", "alert"]
    assert cli.main(args) == 0
    assert "ALERT  rundll32_proxy_execution" in capsys.readouterr().out
    saved = tests / "rundll32_proxy_execution" / "should_match.jsonl"
    assert "REAL-PC" not in saved.read_text()
    assert cli.main(args) == 0
    assert "Already in" in capsys.readouterr().out
    assert len(rules.read_jsonl(saved)) == 1


def test_live_commands_are_tested_events_with_their_own_marker():
    everything = rules.load_all()
    for det in everything:
        if det.live:
            assert checks.live_problem(det, everything) == "", det.name
    det = rules.load_all(["schtasks_create_from_user_path"])[0]
    good = det.live
    det.live = {**good, "command": "schtasks.exe /query", "marker": "query"}
    assert "should_match" in checks.live_problem(det, everything)
    det.live = {**good, "marker": "vigil-lab-test"}
    assert "their alerts would mix" in checks.live_problem(det, everything)


def test_a_live_test_that_a_stock_rule_wins_fails():
    det = rules.load_all(["rundll32_proxy_execution"])[0]
    command = det.should_match[checks.live_index(det)]

    class Api:
        def logtest(self, events):
            stock = {"id": "92057", "level": 12, "description": "stock", "groups": []}
            ours = {"id": "100230", "level": 3, "description": "", "groups": ["vigil_detections"]}
            none = {"id": "", "level": None, "description": "", "groups": []}
            return [stock if e is command else ours if e in det.should_match else none for e in events]

    result = checks.check_one(det, rules.load_all(), Api())
    assert [c.name for c in result.checks if c.passed is False] == ["Live test command fires this rule, not a stock one"]


def live(monkeypatch, tmp_path, hits, capsys):
    env = tmp_path / "indexer.env"
    env.write_text("WAZUH_INDEXER_URL=http://x\nWAZUH_INDEXER_USER=u\nWAZUH_INDEXER_PASSWORD=p\n")
    env.chmod(0o600)
    monkeypatch.setattr(shadow, "search", lambda *a: {"hits": {"hits": hits}})
    code = cli.main(["live-test", "rundll32_proxy_execution", "--minutes", "0", "--env-file", str(env)])
    return code, capsys.readouterr().out


def hit(rule_id):
    return {"_source": {"timestamp": "t", "rule": {"id": rule_id, "level": 3, "description": "d"}}}


def test_live_test_outcomes(monkeypatch, tmp_path, capsys):
    code, out = live(monkeypatch, tmp_path, [hit("92000"), hit("100233")], capsys)
    assert code == 0 and "CAUGHT by rundll32_proxy_execution, rule 100233" in out
    code, out = live(monkeypatch, tmp_path, [hit("92000")], capsys)
    assert code == 1 and "CAUGHT BY A STOCK RULE" in out
    code, out = live(monkeypatch, tmp_path, [], capsys)
    assert code == 1 and "Protection history" in out


def test_live_test_show_needs_no_indexer(capsys):
    assert cli.main(["live-test", "certutil_download", "--show"]) == 0
    assert "certutil.exe -verifyctl" in capsys.readouterr().out


def test_unknown_rule_name():
    with pytest.raises(ValueError):
        cli.main(["test", "nope"])
