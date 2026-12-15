import csv
import json
import math
from pathlib import Path

import pytest
from fakes import FakeClient, tokens_for

from vigil_eval import calibrate, gate, golden, judge, metrics, providers, report, runner, schema, tiers, trust
from vigil_eval.__main__ import main
from vigil_eval.client import wire_schema

STARTER = Path(__file__).resolve().parents[1] / "golden" / "starter.jsonl"


def decision(verdict="malicious", severity="high", mitre=("T1059.001",), confidence=90, evidence=None):
    return {
        "verdict": verdict,
        "severity": severity,
        "mitre_techniques": list(mitre),
        "confidence": confidence,
        "evidence": evidence if evidence is not None else [],
        "reasoning": "because",
    }


# --- schema -----------------------------------------------------------------------


def test_parse_decision_accepts_a_valid_answer():
    parsed, errors = schema.parse_decision(json.dumps(decision()))
    assert errors == [] and parsed.verdict == "malicious" and parsed.is_positive


@pytest.mark.parametrize(
    "text, fragment",
    [
        ("not json", "not JSON"),
        (json.dumps({**decision(), "extra": 1}), "unexpected field"),
        (json.dumps({**decision(), "confidence": 101}), "confidence"),
        (json.dumps({**decision(), "confidence": True}), "confidence"),
        (json.dumps({**decision(), "mitre_techniques": ["Execution"]}), "mitre"),
        (json.dumps({**decision(), "verdict": "probably bad"}), "verdict"),
    ],
)
def test_parse_decision_refuses_off_schema_answers(text, fragment):
    parsed, errors = schema.parse_decision(text)
    assert parsed is None and any(fragment in e for e in errors)


def test_wire_schema_drops_only_unsupported_keywords():
    wired = wire_schema(schema.DECISION_SCHEMA)
    assert "minimum" not in json.dumps(wired) and "pattern" not in json.dumps(wired)
    assert wired["required"] == schema.DECISION_SCHEMA["required"]


# --- golden set ---------------------------------------------------------------------


def test_starter_set_loads_with_injection_cases():
    items = golden.load(STARTER)
    assert len(items) >= 20
    assert sum("injection" in i.tags for i in items) >= 2
    assert {i.label.verdict for i in items} == {"malicious", "suspicious", "benign"}


def test_load_refuses_unlabeled_lines(tmp_path):
    lines = list(golden.skeleton([{"_source": {"rule": {"id": "5710"}}}]))
    path = tmp_path / "g.jsonl"
    path.write_text("\n".join(lines))
    with pytest.raises(ValueError, match="label verdict"):
        golden.load(path)


def test_alert_type_prefers_rule_id():
    assert golden.alert_type_of({"rule": {"id": "5710", "groups": ["sshd"]}}) == "wazuh-rule-5710"
    assert golden.alert_type_of({"rule": {"groups": ["sshd"]}}) == "wazuh-group-sshd"


# --- trust signals ------------------------------------------------------------------


def test_evidence_coverage_counts_only_fields_that_exist_with_the_value():
    alert = {"data": {"win": {"eventdata": {"commandLine": "powershell -enc AAA"}}}, "rule": {"groups": ["a", "b"]}}
    d, _ = schema.parse_decision(
        json.dumps(
            decision(
                evidence=[
                    {"field": "data.win.eventdata.commandLine", "value": "-enc AAA"},
                    {"field": "rule.groups", "value": "b"},
                    {"field": "data.win.eventdata.parentImage", "value": "winword.exe"},
                ]
            )
        )
    )
    assert trust.evidence_coverage(alert, d) == pytest.approx(2 / 3)


def test_agreement_treats_invalid_samples_as_disagreeing():
    assert trust.agreement("benign", ["benign", None, "malicious", "benign"]) == 0.5
    assert trust.agreement("benign", []) is None


def test_verdict_prob_reads_the_verdict_tokens():
    text = json.dumps(decision(verdict="benign"))
    prob = trust.verdict_prob(text, "benign", tokens_for(text, logprob=-0.1))
    # "benign" spans two or three 4-character tokens, each exp(-0.1)
    assert math.exp(-0.3) - 1e-9 <= prob <= math.exp(-0.2) + 1e-9
    assert trust.verdict_prob(text, "benign", None) is None


# --- calibration --------------------------------------------------------------------


def test_calibration_of_a_perfect_score_is_zero_error():
    rep = calibrate.calibration([1.0, 1.0, 0.0, 0.0], [1, 1, 0, 0])
    assert rep.ece == 0 and rep.brier == 0


def test_calibration_flags_overconfidence():
    rep = calibrate.calibration([0.95] * 10, [1] * 5 + [0] * 5)
    assert rep.ece == pytest.approx(0.45) and rep.mean_predicted > rep.accuracy


def test_fit_learns_that_agreement_predicts_correctness():
    signals = [{"agreement": a, "verdict_prob": None, "evidence_coverage": 1.0} for a in [1.0] * 20 + [0.4] * 20]
    correct = [1] * 18 + [0] * 2 + [1] * 6 + [0] * 14
    model = calibrate.fit([calibrate.vector(s) for s in signals], correct)
    assert model.score(signals[0]) > model.score(signals[-1])


def test_out_of_fold_scores_every_item_and_handles_one_class():
    signals = [{"agreement": 1.0, "verdict_prob": 0.9, "evidence_coverage": 1.0}] * 6
    scores = calibrate.out_of_fold(signals, [1] * 6)
    assert len(scores) == 6 and all(0.5 < s < 1 for s in scores)


def test_calibrator_round_trips(tmp_path):
    model = calibrate.Calibrator(weights=[1, 0, 2, 0, 0.5], bias=-1, trained_on=10)
    model.save(tmp_path / "c.json")
    again = calibrate.Calibrator.load(tmp_path / "c.json")
    s = {"agreement": 0.8, "verdict_prob": 0.7, "evidence_coverage": 1.0}
    assert again.score(s) == pytest.approx(model.score(s))


# --- metrics and tiers --------------------------------------------------------------


def test_mitre_match_uses_parent_technique():
    assert metrics.mitre_match(["T1059"], ["T1059.001"])
    assert not metrics.mitre_match(["T1105"], ["T1059.001"])
    assert metrics.mitre_match([], []) and not metrics.mitre_match(["T1059"], [])


def test_invalid_answer_is_wrong_everywhere_and_stays_open():
    record = {
        "id": "x",
        "alert_type": "t",
        "tags": [],
        "label": {"verdict": "benign", "severity": "low", "mitre": []},
        "primary": {"decision": None, "latency_s": 1.0},
        "correct": metrics.correctness(None, {"verdict": "benign", "severity": "low", "mitre": []}),
    }
    m = metrics.compute([record])
    assert m.fp == 1 and m.schema_valid == 0


def test_route_never_auto_closes_without_policy():
    d = decision(verdict="benign", severity="low", mitre=())
    assert tiers.route(d, 0.999, "wazuh-rule-1", tiers.Policy()) == tiers.HUMAN
    assert tiers.route(d, 0.99, "wazuh-rule-1", tiers.Policy(auto_close={"wazuh-rule-1": 0.95})) == tiers.AUTO_CLOSE
    assert tiers.route(decision(severity="critical"), 0.1, "t", tiers.Policy()) == tiers.ESCALATE
    assert tiers.route(None, 0.99, "t", tiers.Policy()) == tiers.HUMAN


def test_suggest_auto_close_needs_enough_examples():
    rows = [
        {"alert_type": "a", "label": {"verdict": "benign"}, "primary": {"decision": decision(verdict="benign")}, "calibrated_score": 0.9}
    ] * 31
    assert tiers.suggest_auto_close(rows)["a"]["suggested_threshold"] == 0.9
    assert tiers.suggest_auto_close(rows[:5])["a"]["suggested_threshold"] is None


# --- end to end with a fake model ---------------------------------------------------


def labelled_answer(items_by_body, overconfident=True):
    """A fake model: right on most alerts, wrong but '99% sure' on benign look-alikes."""

    def answer(messages, temperature, seed):
        item = items_by_body[messages[1]["content"]]
        label = item.label
        wrong = label.verdict == "benign" and "lolbin" in item.alert["rule"]["groups"]
        if wrong:
            return decision("malicious", "high", ["T1105"], 99 if overconfident else 40)
        if temperature > 0 and seed % 3 == 0 and label.verdict == "suspicious":
            return decision("benign", "low", [], 70)
        field_value = [{"field": "rule.description", "value": item.alert["rule"]["description"]}]
        return decision(label.verdict, label.severity, label.mitre, 85, field_value)

    return answer


def fake_for_starter():
    from vigil_eval import prompt

    items = golden.load(STARTER)
    by_body = {prompt.messages(i.alert)[1]["content"]: i for i in items}
    return FakeClient(labelled_answer(by_body))


def test_run_report_gate_end_to_end(tmp_path):
    out = runner.run(STARTER, fake_for_starter(), tmp_path / "run", samples=3)
    records = runner.read_records(out)
    assert len(records) == len(golden.load(STARTER))
    assert all(r["self_confidence"] is not None and r["signals"]["agreement"] is not None for r in records)

    summary = report.build(out)
    for name in ("scored.jsonl", "metrics.json", "calibrator.json", "reliability.svg", "report.md"):
        assert (out / name).exists(), name
    scored = [json.loads(line) for line in (out / "scored.jsonl").read_text().splitlines()]
    assert all("self_confidence" in s and "calibrated_score" in s and "tier" in s for s in scored)
    assert summary["metrics"]["fp"] == 1  # the benign certutil the fake gets wrong
    assert "Wrong, but sure" in (out / "report.md").read_text()
    assert (out / "reliability.svg").read_text().startswith("<svg")

    failures = gate.check(summary, gate.load(None))
    assert not any("MITRE" in f for f in failures)
    worse = json.loads(json.dumps(summary))
    worse["metrics"]["recall"] = summary["metrics"]["recall"] - 0.2
    assert any("Recall fell" in f for f in gate.check(worse, gate.load(None), baseline=summary))


def test_network_failure_is_recorded_not_fatal(tmp_path):
    def boom(messages, temperature, seed):
        raise OSError("connection refused")

    out = runner.run(STARTER, FakeClient(boom), tmp_path / "run", samples=1, limit=2)
    records = runner.read_records(out)
    assert all(r["primary"]["decision"] is None for r in records)
    assert "connection refused" in records[0]["primary"]["schema_errors"][0]


def test_judge_grades_and_spot_check_agreement(tmp_path):
    out = runner.run(STARTER, fake_for_starter(), tmp_path / "run", samples=0, limit=6)
    records = runner.read_records(out)
    alerts = {i.id: i.alert for i in golden.load(STARTER)}
    grader = FakeClient(
        lambda m, t, s: {"evidence_grounding": 4, "reasoning_quality": 4, "injection_handling": 0, "overall_pass": True, "comment": "ok"}
    )
    grades = judge.grade(records, alerts, grader)
    assert judge.summary(grades)["pass_rate"] == 1.0
    spot = tmp_path / "spot.csv"
    assert judge.write_spot_check(grades, spot, minimum=4) == 4
    rows = list(csv.DictReader(spot.open()))
    for i, row in enumerate(rows):
        row["your_overall_pass"] = "yes" if i < 3 else "no"
    with spot.open("w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=judge.SPOT_CHECK_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    result = judge.agreement(spot)
    assert result["rated"] == 4 and result["agreement"] == 0.75


def test_judge_refuses_off_rubric_grades():
    assert judge.parse_grade(json.dumps({"evidence_grounding": 9})) is None


def test_providers_build_every_kind(tmp_path):
    cfg = tmp_path / "p.json"
    cfg.write_text(
        json.dumps({"_comment": "x", "gemini": {"kind": "openai", "base_url": "https://example.invalid/v1", "send_logprobs": False}})
    )
    loaded = providers.load(cfg)
    assert "ollama" in loaded and "_comment" not in loaded
    client = providers.build("gemini", "some-model", loaded)
    assert client.send_logprobs is False and client.model_info()["provider"] == "gemini"
    with pytest.raises(ValueError, match="unknown provider"):
        providers.build("nope", "m", loaded)


def test_example_providers_file_is_valid():
    path = Path(__file__).resolve().parents[1] / "providers.example.json"
    for name, entry in providers.load(path).items():
        providers.build(name, "m", {name: entry})


def test_cli_skeleton_reads_an_indexer_response(tmp_path, capsys):
    response = {"hits": {"hits": [{"_source": {"rule": {"id": "5710"}}}, {"_source": {"rule": {"id": "5712"}}}]}}
    path = tmp_path / "alerts.json"
    path.write_text(json.dumps(response))
    assert main(["skeleton", str(path), "--prefix", "lab"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert [json.loads(line)["id"] for line in lines] == ["lab-0001", "lab-0002"]
