"""Command line: python -m vigil_detect <command>. Run from lab/detections.

convert                 write wazuh/<name>.xml for every Sigma rule
check [--logtest]       lint, convert-check and replay every rule; --logtest adds Wazuh
sandbox up|down         start or remove the throwaway Wazuh test manager (Docker)
draft ...               the AI detection agent: draft a rule and open a pull request
bundle                  print the single rule file that deploy uploads
deploy ...              upload the rules to your Wazuh manager (run on the lab host)
shadow-report ...       hits per shadow rule from the Wazuh indexer, and promotion advice
promote NAME ...        open a pull request that moves a shadow rule to live
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import List, Optional

from . import DETECTIONS, checks, convert, rules, sandbox


def cmd_convert(args: argparse.Namespace) -> int:
    failed = 0
    for det in rules.load_all(args.names):
        current = det.xml_path.read_text(encoding="utf-8") if det.xml_path.exists() else None
        if convert.is_hand_written(current):
            print(f"skip  {det.name}: hand-written XML")
            continue
        if det.stage == "off":
            if det.xml_path.exists():
                det.xml_path.unlink()
            print(f"off   {det.name}: status {det.status}, no XML")
            continue
        try:
            xml = convert.to_wazuh(det)
        except convert.Unsupported as exc:
            print(f"FAIL  {det.name}: {exc}")
            failed += 1
            continue
        det.xml_path.parent.mkdir(parents=True, exist_ok=True)
        det.xml_path.write_text(xml, encoding="utf-8")
        print(f"ok    {det.name} -> wazuh/{det.xml_path.name}")
    # A Wazuh file whose Sigma rule is gone would deploy a rule nobody can see.
    names = {p.stem for p in rules.RULES_DIR.glob("*.yml")}
    for xml_path in rules.WAZUH_DIR.glob("*.xml"):
        if xml_path.stem not in names:
            print(f"warn  wazuh/{xml_path.name} has no rules/{xml_path.stem}.yml")
    return 1 if failed else 0


def _api_for_check(args: argparse.Namespace):
    if not args.logtest:
        return None
    if args.start_sandbox:
        sandbox.up(port=args.sandbox_port)
    api = sandbox.client(args.sandbox_port)
    api.wait_ready(args.sandbox_wait)
    sandbox.prepare(api, args.sandbox_wait)
    files = {}
    for det in rules.load_all():
        if det.stage != "off" and det.xml_path.exists():
            files[det.name] = det.xml_path.read_text(encoding="utf-8")
    sandbox.load_rules(api, files)
    return api


def cmd_check(args: argparse.Namespace) -> int:
    everything = rules.load_all()
    selected = rules.load_all(args.names) if args.names else everything
    api = _api_for_check(args)
    try:
        results = checks.check_all(selected, everything, api)
    finally:
        if args.logtest and args.start_sandbox and args.stop_sandbox:
            sandbox.down()
    engines = ["sigma_replay"] + (["wazuh_logtest"] if api is not None else [])
    report = checks.markdown(results, engines)
    print(report)
    if args.json:
        Path(args.json).write_text(json.dumps([r.to_dict() for r in results], indent=2), encoding="utf-8")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(report)
    return 0 if all(r.passed for r in results) else 1


def cmd_sandbox(args: argparse.Namespace) -> int:
    if args.action == "up":
        sandbox.up(port=args.sandbox_port)
        api = sandbox.client(args.sandbox_port)
        api.wait_ready(args.sandbox_wait)
        sandbox.prepare(api, args.sandbox_wait)
        print(
            f"Wazuh test manager is up on https://localhost:{args.sandbox_port} (container {sandbox.CONTAINER})"
        )
    else:
        sandbox.down()
        print("removed")
    return 0


def cmd_bundle(args: argparse.Namespace) -> int:
    from . import deploy

    print(deploy.bundle(), end="")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m vigil_detect",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("convert", help="write the Wazuh XML for each Sigma rule")
    p.add_argument("names", nargs="*")
    p.set_defaults(func=cmd_convert)

    def sandbox_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--sandbox-port", type=int, default=sandbox.PORT)
        p.add_argument("--sandbox-wait", type=float, default=240)

    p = sub.add_parser("check", help="lint, convert-check and replay the rules")
    p.add_argument("names", nargs="*")
    p.add_argument("--logtest", action="store_true", help="also replay through a Wazuh test manager")
    p.add_argument("--start-sandbox", action="store_true", help="start the Docker test manager first")
    p.add_argument("--stop-sandbox", action="store_true", help="remove it afterwards")
    p.add_argument("--json", help="also write the results as JSON to this path")
    sandbox_args(p)
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("sandbox", help="start or remove the Wazuh test manager")
    p.add_argument("action", choices=["up", "down"])
    sandbox_args(p)
    p.set_defaults(func=cmd_sandbox)

    p = sub.add_parser("bundle", help="print the rule file deploy uploads")
    p.set_defaults(func=cmd_bundle)

    from . import agent, deploy, shadow

    agent.add_parser(sub)
    deploy.add_parser(sub)
    shadow.add_parser(sub)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    os.chdir(DETECTIONS)
    sys.exit(main())
