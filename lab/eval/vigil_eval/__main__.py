"""Command line: python -m vigil_eval <command> (run from lab/eval).

  run        evaluate a golden set with a model and record every decision
  report     calibrate, route tiers, chart both confidences, write report.md
  gate       pass or fail a scored run against thresholds (and a previous run)
  judge      grade a run's decisions with any provider as the judge
  agreement  compare your spot-check grades with the judge's
  skeleton   turn exported Wazuh alerts into golden-set lines to label
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import gate, golden, judge, providers, report, runner


def _run_dir(base: Path, model: str) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe = "".join(ch if ch.isalnum() or ch in "-._" else "_" for ch in model)
    return base / f"{stamp}-{safe}"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="vigil_eval", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("run", help="evaluate a golden set")
    p.add_argument("--golden", type=Path, required=True)
    p.add_argument("--provider", default="ollama")
    p.add_argument("--providers", type=Path, help="providers JSON (see providers.example.json)")
    p.add_argument("--model", required=True)
    p.add_argument("--samples", type=int, default=5, help="extra samples for agreement (0 turns it off)")
    p.add_argument("--sample-temperature", type=float, default=0.7)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--limit", type=int)
    p.add_argument("--out", type=Path, default=Path("runs"))
    p.add_argument("--report", action="store_true", help="also write the report when done")

    p = sub.add_parser("report", help="score a run")
    p.add_argument("run_dir", type=Path)
    p.add_argument("--policy", type=Path, help="trust tier policy JSON")
    p.add_argument("--fn-weight", type=float, default=5.0)

    p = sub.add_parser("gate", help="check a scored run")
    p.add_argument("run_dir", type=Path)
    p.add_argument("--gate", type=Path, help="thresholds JSON (defaults to the old lab baseline)")
    p.add_argument("--baseline", type=Path, help="metrics.json of the run to compare against")

    p = sub.add_parser("judge", help="grade a run with an LLM judge")
    p.add_argument("run_dir", type=Path)
    p.add_argument("--golden", type=Path, required=True)
    p.add_argument("--provider", required=True)
    p.add_argument("--providers", type=Path)
    p.add_argument("--model", required=True)
    p.add_argument("--spot-share", type=float, default=0.1)

    p = sub.add_parser("agreement", help="your spot-check grades vs the judge's")
    p.add_argument("csv", type=Path)

    p = sub.add_parser("skeleton", help="golden-set lines from exported alerts")
    p.add_argument("alerts", type=Path, help="JSON array, an indexer search response, or JSONL")
    p.add_argument("--prefix", default="wazuh")

    args = parser.parse_args(argv)

    if args.command == "run":
        client = providers.build(args.provider, args.model, providers.load(args.providers))
        out = runner.run(
            args.golden,
            client,
            _run_dir(args.out, f"{args.provider}-{args.model}"),
            samples=args.samples,
            sample_temperature=args.sample_temperature,
            seed=args.seed,
            limit=args.limit,
            progress=lambda line: print(line, file=sys.stderr),
        )
        print(out)
        if args.report:
            report.build(out)
            print(out / "report.md")
        return 0

    if args.command == "report":
        report.build(args.run_dir, args.policy, args.fn_weight)
        print(args.run_dir / "report.md")
        return 0

    if args.command == "gate":
        summary_path = args.run_dir / "metrics.json"
        if not summary_path.exists():
            report.build(args.run_dir)
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        baseline = json.loads(args.baseline.read_text(encoding="utf-8")) if args.baseline else None
        failures = gate.check(summary, gate.load(args.gate), baseline)
        for failure in failures:
            print(f"FAIL: {failure}")
        print("PASS" if not failures else f"{len(failures)} gate check(s) failed")
        return 1 if failures else 0

    if args.command == "judge":
        records = runner.read_records(args.run_dir)
        alerts = {item.id: item.alert for item in golden.load(args.golden)}
        client = providers.build(args.provider, args.model, providers.load(args.providers))
        grades = judge.grade(records, alerts, client)
        safe = "".join(ch if ch.isalnum() or ch in "-._" else "_" for ch in f"{args.provider}-{args.model}")
        runner.write_jsonl(args.run_dir / f"judge-{safe}.jsonl", grades)
        spot = args.run_dir / f"spot-check-{safe}.csv"
        count = judge.write_spot_check(grades, spot, share=args.spot_share)
        print(json.dumps(judge.summary(grades), indent=2))
        print(f"{count} items to grade by hand: {spot}")
        return 0

    if args.command == "agreement":
        print(json.dumps(judge.agreement(args.csv), indent=2))
        return 0

    if args.command == "skeleton":
        text = args.alerts.read_text(encoding="utf-8").strip()
        if text.startswith("{") and "\n{" in text:
            alerts = [json.loads(line) for line in text.splitlines() if line.strip()]
        else:
            data = json.loads(text)
            alerts = data["hits"]["hits"] if isinstance(data, dict) and "hits" in data else data
        for line in golden.skeleton(alerts, args.prefix):
            print(line)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
