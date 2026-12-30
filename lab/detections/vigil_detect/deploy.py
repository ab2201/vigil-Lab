"""Deploy the merged rules to your Wazuh manager: continuous delivery, pull-based.

Nothing on GitHub can reach your own network. Instead, a timer on the lab host (WSL) runs
``deploy-from-main.sh`` every 15 minutes: it fast-forwards a clean checkout to
``origin/main`` and runs ``python -m vigil_detect deploy``, which:

1. refuses unless the checkout is exactly ``origin/main`` (only reviewed, merged rules ship);
2. re-runs the offline checks (lint, conversion, Sigma replay); any failure stops it;
3. builds one file, ``vigil_detections.xml``, from every rule not deprecated
   (shadow rules at level 3, live rules at their Sigma level);
4. does nothing if the manager already has that exact file;
5. uploads it over the Wazuh API, asks the manager to validate its configuration, and
   puts the previous file back (or removes the new one, if there was none) if either fails;
6. restarts the manager, checks every expected rule id is loaded, and appends one line
   to the deploy log (commit, time, file hash, rule ids).

Rolling back is ``git revert`` of the pull request: the next run deploys the file
without that rule. The API user needs only rule-file and restart rights; see the runbook.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional

from . import DETECTIONS, REPO, checks, convert, rules
from .wazuh_api import WazuhAPI, WazuhAPIError

REMOTE_FILE = "vigil_detections.xml"
STATE_DIR = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state")) / "vigil-detect"


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(REPO), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def bundle(commit: Optional[str] = None) -> str:
    """Every deployable rule's XML, in name order, as one Wazuh rule file."""
    parts = [
        "<!-- vigil-lab detections, deployed by vigil_detect. Do not edit on the manager:",
        "     change lab/detections in git and merge a pull request. -->",
    ]
    if commit:
        parts.append(f"<!-- commit {commit} -->")
    for det in rules.load_all():
        if det.stage == "off" or not det.xml_path.exists():
            continue
        parts.append(det.xml_path.read_text(encoding="utf-8").rstrip("\n"))
    return "\n".join(parts) + "\n"


def expected_ids() -> List[int]:
    ids: List[int] = []
    for det in rules.load_all():
        if det.stage == "off" or not det.xml_path.exists():
            continue
        from core.detections import wazuh_xml

        for element, _ in wazuh_xml.parse_all(det.xml_path.read_text(encoding="utf-8")):
            rid = wazuh_xml.rule_id(element)
            if rid and rid.isdigit():
                ids.append(int(rid))
    return sorted(ids)


def _load_env(path: Optional[str]) -> Dict[str, str]:
    values: Dict[str, str] = {}
    if not path:
        return values
    p = Path(path).expanduser()
    if not p.exists():
        return values
    if p.stat().st_mode & 0o077:
        raise SystemExit(f"{p} must be readable by you only: chmod 600 {p}")
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def _log(entry: Dict[str, object]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with open(STATE_DIR / "deploys.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")


def _put_back(api: WazuhAPI, previous: Optional[str]) -> None:
    """Leave the manager with the rule file it had before this deploy, or with none."""
    if api.get_rule_file(REMOTE_FILE) == previous:
        return  # Wazuh restores an existing file itself when it refuses an upload
    if previous is not None:
        api.put_rule_file(REMOTE_FILE, previous)
    else:
        api.delete_rule_file(REMOTE_FILE)


def cmd_deploy(args: argparse.Namespace) -> int:
    env = {**_load_env(args.env_file), **{k: v for k, v in os.environ.items() if k.startswith("WAZUH_")}}
    url = args.url or env.get("WAZUH_API_URL", "https://localhost:55000")
    user = env.get("WAZUH_DEPLOY_USER")
    password = env.get("WAZUH_DEPLOY_PASSWORD")
    ca_file = args.ca_file or env.get("WAZUH_CA_FILE") or None

    commit = _git("rev-parse", "HEAD")
    if not args.allow_any_commit:
        _git("fetch", "--quiet", "origin", "main")
        main = _git("rev-parse", "origin/main")
        if commit != main:
            print(
                f"refusing: checkout is {commit[:12]}, origin/main is {main[:12]}. Only merged rules deploy."
            )
            return 2
        if _git("status", "--porcelain", "--", str(DETECTIONS.relative_to(REPO))):
            print("refusing: lab/detections has local changes")
            return 2

    everything = rules.load_all()
    results = checks.check_all(everything, everything)
    bad = [r.name for r in results if not r.passed]
    if bad:
        print("refusing: these rules fail their checks: " + ", ".join(bad))
        return 1

    content = bundle(commit)
    digest = hashlib.sha256(content.encode()).hexdigest()
    ids = expected_ids()
    print(f"{len(ids)} Wazuh rules from commit {commit[:12]}, sha256 {digest[:16]}")
    if args.dry_run:
        print(content)
        return 0
    if not user or not password:
        print("set WAZUH_DEPLOY_USER and WAZUH_DEPLOY_PASSWORD (in the env file)")
        return 2

    api = WazuhAPI(url, user, password, ca_file=ca_file, insecure_localhost=args.insecure_localhost)
    previous = api.get_rule_file(REMOTE_FILE)
    if previous == content:
        print("the manager already has this file: nothing to do")
        return 0
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    if previous is not None:
        (STATE_DIR / "previous_vigil_detections.xml").write_text(previous, encoding="utf-8")

    try:
        api.put_rule_file(REMOTE_FILE, content)
        problem = api.validate()
    except WazuhAPIError as exc:
        # Wazuh tests the rules during the upload. When it refuses a first upload, it
        # leaves the refused file in place.
        problem = str(exc)
    if problem:
        print(f"the manager rejected the new rules, putting the previous state back: {problem}")
        _put_back(api, previous)
        _log(
            {
                "at": dt.datetime.now(dt.timezone.utc).isoformat(),
                "commit": commit,
                "sha256": digest,
                "result": "rejected",
                "detail": problem,
            }
        )
        return 1
    api.restart()
    time.sleep(20)  # the restart is asynchronous: let the old API go away before waiting on the new one
    api.wait_ready(300)
    loaded = api.loaded_rule_ids(ids)
    missing = sorted(set(ids) - set(loaded))
    result = "deployed" if not missing else "deployed, rules missing"
    _log(
        {
            "at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "commit": commit,
            "sha256": digest,
            "result": result,
            "ids": ids,
            "missing": missing,
            "stages": {d.name: d.stage for d in everything},
        }
    )
    print(f"{result}; manager restarted" + (f"; not loaded: {missing}" if missing else ""))
    return 0 if not missing else 1


def add_parser(sub) -> None:
    p = sub.add_parser("deploy", help="upload the rules to your Wazuh manager (lab host only)")
    p.add_argument(
        "--env-file",
        default="~/.config/vigil-detect/deploy.env",
        help="file with WAZUH_API_URL, WAZUH_DEPLOY_USER, WAZUH_DEPLOY_PASSWORD (chmod 600)",
    )
    p.add_argument("--url", help="Wazuh API URL (default from the env file)")
    p.add_argument("--ca-file", help="CA certificate that signed the Wazuh API certificate")
    p.add_argument(
        "--insecure-localhost",
        action="store_true",
        help="skip TLS checks; only allowed when the API is on localhost",
    )
    p.add_argument("--dry-run", action="store_true", help="print what would be uploaded")
    p.add_argument(
        "--allow-any-commit",
        action="store_true",
        help="testing only: deploy a checkout that is not origin/main",
    )
    p.set_defaults(func=cmd_deploy)


__all__ = ["bundle", "expected_ids", "add_parser", "WazuhAPIError", "convert"]
