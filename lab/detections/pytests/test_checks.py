import copy

from vigil_detect import checks, rules


class FakeLogtest:
    """Answers like Wazuh logtest: the rule id each event ends on."""

    def __init__(self, decide):
        self.decide = decide

    def logtest(self, events):
        return [self.decide(e) for e in events]


def ps():
    return rules.load(rules.RULES_DIR / "powershell_encoded_command.yml")


def test_starter_rules_pass_offline_checks():
    everything = rules.load_all()
    for result in checks.check_all(everything, everything):
        assert result.passed, checks.markdown([result], ["sigma_replay"])


def test_a_false_positive_fails_the_rule():
    det = ps()
    det.should_not_match = det.should_not_match + [copy.deepcopy(det.should_match[0])]
    result = checks.check_one(det, rules.load_all())
    assert not result.passed
    assert result.engines["sigma_replay"].fp == 1


def test_a_hard_coded_host_fails_vigil_lint():
    det = ps()
    det.text = det.text.replace(
        "condition: all of selection_*",
        "selection_host:\n    Computer: 'dc01.corp.local'\n  condition: all of selection_*",
    )
    result = checks.check_one(det, rules.load_all())
    failed = [c.name for c in result.checks if c.passed is False and c.blocking]
    assert any("Not tied to one host" in n for n in failed)


def test_logtest_counts_stock_wins_apart_from_misses():
    det = ps()
    first = det.should_match[0]

    def decide(event):
        if event is first:
            return {"id": "92057", "level": 12, "description": "stock", "groups": ["windows"]}
        if event in det.should_match:
            return {"id": "100100", "level": 3, "description": "ours", "groups": ["vigil_detections"]}
        return {"id": "61603", "level": 0, "description": "sysmon 1", "groups": ["sysmon"]}

    result = checks.check_one(det, rules.load_all(), FakeLogtest(decide))
    counts = result.engines["wazuh_logtest"]
    assert (counts.tp, counts.fn, counts.covered, counts.fp) == (len(det.should_match) - 1, 0, 1, 0)
    assert result.passed


def test_logtest_miss_fails():
    det = ps()
    result = checks.check_one(
        det,
        rules.load_all(),
        FakeLogtest(lambda e: {"id": "61603", "level": 0, "description": "", "groups": []}),
    )
    assert result.engines["wazuh_logtest"].fn == len(det.should_match)
    assert not result.passed


def test_id_clash_is_caught():
    everything = rules.load_all()
    det = ps()
    det.doc["wazuh_rule_id"] = 100110  # certutil's
    result = checks.check_one(det, everything)
    clash = [c for c in result.checks if c.name == "Wazuh ids not used by another rule"][0]
    assert clash.passed is False
