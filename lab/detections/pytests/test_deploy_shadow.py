from vigil_detect import deploy, rules, shadow


def test_bundle_holds_every_deployed_rule_once():
    text = deploy.bundle("abc123")
    assert "commit abc123" in text
    for det in rules.load_all():
        assert text.count(f"sigma:{det.name} ") >= 1
    ids = deploy.expected_ids()
    assert {100200, 100201, 100210, 100211, 100220, 100221} <= set(ids)
    assert len(ids) == len(set(ids))


def test_deprecated_rules_are_left_out(monkeypatch):
    real = rules.load_all

    def with_one_off(names=None):
        found = real(names)
        next(d for d in found if d.name == "certutil_download").doc["status"] = "deprecated"
        return found

    monkeypatch.setattr(rules, "load_all", with_one_off)
    assert "sigma:certutil_download " not in deploy.bundle()


def test_shadow_query_filters_rule_ids_and_window():
    body = shadow.query(["100200", "100201"], 7)
    filters = body["query"]["bool"]["filter"]
    assert {"terms": {"rule.id": ["100200", "100201"]}} in filters
    assert {"range": {"timestamp": {"gte": "now-7d"}}} in filters


def test_shadow_verdicts():
    assert shadow.verdict(0, 2.0, 7, 5).startswith("wait")
    assert shadow.verdict(0, 8.0, 7, 5).startswith("ready (quiet")
    assert shadow.verdict(80, 8.0, 7, 5).startswith("too noisy")
    assert shadow.verdict(3, 8.0, 7, 5).startswith("ready if every hit")
    assert shadow.verdict(0, None, 7, 5) == "not on main yet"
