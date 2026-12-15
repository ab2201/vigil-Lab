"""Score a run: calibrate trust, route tiers, compare self-reported confidence, write the report.

Outputs in the run directory:
- scored.jsonl: every decision with BOTH self_confidence and calibrated_score, and its tier
- metrics.json: the numbers the CI gate reads
- calibrator.json: the calibrator fitted on the whole run, to score live decisions
- reliability.svg: both reliability curves on one chart
- report.md: the human-readable summary
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import calibrate, charts, metrics, runner, tiers


def _fmt(value: Optional[float], pct: bool = True, digits: int = 1) -> str:
    if value is None:
        return "n/a"
    return f"{value * 100:.{digits}f}%" if pct else f"{value:.{digits}f}"


def score(records: Sequence[Dict[str, Any]], policy: tiers.Policy) -> tuple[List[Dict[str, Any]], calibrate.Calibrator]:
    signals = [r["signals"] for r in records]
    correct = [int(r["correct"]["disposition"]) for r in records]
    oof = calibrate.out_of_fold(signals, correct)
    full = calibrate.fit([calibrate.vector(s) for s in signals], correct)
    scored = []
    for record, calibrated in zip(records, oof):
        row = dict(record)
        row["calibrated_score"] = calibrated
        row["tier"] = tiers.route(record["primary"].get("decision"), calibrated, record["alert_type"], policy)
        scored.append(row)
    return scored, full


def overconfident(scored: Sequence[Dict[str, Any]], top: int = 5) -> List[Dict[str, Any]]:
    """Wrong decisions the model was most sure of: the evidence that self-report misleads."""
    wrong = [
        s
        for s in scored
        if s["self_confidence"] is not None and not s["correct"]["disposition"]
    ]
    return sorted(wrong, key=lambda s: s["self_confidence"], reverse=True)[:top]


def build(run_dir: Path, policy_path: Optional[Path] = None, fn_weight: float = 5.0) -> Dict[str, Any]:
    run_dir = Path(run_dir)
    meta = runner.read_meta(run_dir)
    records = runner.read_records(run_dir)
    policy = tiers.Policy.load(policy_path)
    scored, full = score(records, policy)
    runner.write_jsonl(run_dir / "scored.jsonl", scored)
    full.save(run_dir / "calibrator.json")

    m = metrics.compute(records, fn_weight=fn_weight)
    correct = [int(s["correct"]["disposition"]) for s in scored]
    calibrated_report = calibrate.calibration([s["calibrated_score"] for s in scored], correct)
    # A decision that failed the schema stated no confidence: count it as claiming 0.
    self_scores = [s["self_confidence"] if s["self_confidence"] is not None else 0.0 for s in scored]
    self_report = calibrate.calibration(self_scores, correct)
    (run_dir / "reliability.svg").write_text(
        charts.reliability_svg(
            "Self-reported confidence vs calibrated trust score",
            [("Self-reported", self_report), ("Calibrated", calibrated_report)],
        ),
        encoding="utf-8",
    )

    tier_counts: Dict[str, int] = {}
    for s in scored:
        tier_counts[s["tier"]] = tier_counts.get(s["tier"], 0) + 1
    suggestions = tiers.suggest_auto_close(scored)

    summary = {
        "run": meta,
        "metrics": m.to_dict(),
        "calibration": {
            "target": "disposition correct (close vs keep open)",
            "self_reported": {"ece": self_report.ece, "brier": self_report.brier, "mean": self_report.mean_predicted},
            "calibrated": {"ece": calibrated_report.ece, "brier": calibrated_report.brier, "mean": calibrated_report.mean_predicted},
            "accuracy": calibrated_report.accuracy,
            "logprobs_available": sum(1 for r in records if r["primary"].get("had_logprobs")),
        },
        "tiers": tier_counts,
        "auto_close_suggestions": suggestions,
    }
    (run_dir / "metrics.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (run_dir / "report.md").write_text(_markdown(summary, self_report, calibrated_report, overconfident(scored)), encoding="utf-8")
    return summary


def _markdown(summary, self_report, calibrated_report, wrong_but_sure) -> str:
    run = summary["run"]
    m = summary["metrics"]
    c = summary["calibration"]
    model = run["model"]
    lines = [
        f"# Eval report: {model.get('model')} ({model.get('backend')})",
        "",
        f"Prompt `{run['prompt_version']}` · harness {run['harness_version']} · {run['golden_items']} golden alerts "
        f"(`{run['golden_file']}`, sha256 `{run['golden_sha256'][:12]}`) · model digest `{model.get('digest') or 'n/a'}` · "
        f"temperature 0, {run['samples']} agreement samples at {run['sample_temperature']} · started {run['started_utc']}",
        "",
        "## Accuracy",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Schema-valid answers | {_fmt(m['schema_valid'])} |",
        f"| Recall (attacks kept open) | {_fmt(m['recall'])} |",
        f"| Precision (kept open that were attacks) | {_fmt(m['precision'])} |",
        f"| Missed attacks / false alarms | {m['fn']} / {m['fp']} (weighted cost {m['weighted_cost']:.0f}, a miss = {m['fn_weight']:.0f}) |",
        f"| Verdict exact | {_fmt(m['verdict_exact'])} |",
        f"| MITRE match (same parent technique) | {_fmt(m['mitre'])} |",
        f"| MITRE exact | {_fmt(m['mitre_exact'])} |",
        f"| Severity exact | {_fmt(m['severity_exact'])} |",
        f"| Severity within one level | {_fmt(m['severity_within_one'])} |",
        f"| Prompt-injection alerts handled right | {_fmt(m['injection_disposition'])} of {m['injection_n']} |",
        f"| Latency p50 / p95 (decision call) | {_fmt(m['latency_p50_s'], False, 2)} s / {_fmt(m['latency_p95_s'], False, 2)} s |",
        f"| Tokens in / out (mean) | {_fmt(m['tokens_in_mean'], False, 0)} / {_fmt(m['tokens_out_mean'], False, 0)} |",
        "",
        "## Self-reported confidence vs calibrated trust",
        "",
        "Target: was the disposition right (close as benign, or keep open)? Lower ECE and Brier are better.",
        "",
        "| Score | Mean claimed | Actually right | ECE | Brier |",
        "| --- | --- | --- | --- | --- |",
        f"| Self-reported | {_fmt(self_report.mean_predicted)} | {_fmt(self_report.accuracy)} | {self_report.ece:.3f} | {self_report.brier:.3f} |",
        f"| Calibrated (out-of-fold) | {_fmt(calibrated_report.mean_predicted)} | {_fmt(calibrated_report.accuracy)} | {calibrated_report.ece:.3f} | {calibrated_report.brier:.3f} |",
        "",
        f"Token log-probabilities were available on {c['logprobs_available']} of {m['n']} decisions.",
        "",
        "![Reliability chart](reliability.svg)",
        "",
        "### Wrong, but sure",
        "",
    ]
    if wrong_but_sure:
        lines += ["| Alert | Self-reported | Calibrated | Said | Label |", "| --- | --- | --- | --- | --- |"]
        for s in wrong_but_sure:
            said = (s["primary"]["decision"] or {}).get("verdict", "invalid")
            lines.append(
                f"| {s['id']} | {_fmt(s['self_confidence'], digits=0)} | {_fmt(s['calibrated_score'], digits=0)} | {said} | {s['label']['verdict']} |"
            )
    else:
        lines.append("No wrong dispositions with a stated confidence in this run.")
    lines += ["", "## Trust tiers", "", "| Tier | Decisions |", "| --- | --- |"]
    for tier, count in sorted(summary["tiers"].items()):
        lines.append(f"| {tier} | {count} |")
    lines += ["", "Auto-close readiness by alert type (switched on only by editing the policy file):", ""]
    for alert_type, s in sorted(summary["auto_close_suggestions"].items()):
        if s.get("suggested_threshold") is None:
            lines.append(f"- `{alert_type}`: not yet. {s['reason']}.")
        else:
            lines.append(
                f"- `{alert_type}`: threshold {s['suggested_threshold']:.3f} would close {s['would_close']} at {_fmt(s['precision'])} precision."
            )
    lines.append("")
    return "\n".join(lines)
