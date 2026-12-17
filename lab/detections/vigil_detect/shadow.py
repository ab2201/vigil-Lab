"""Shadow mode: measure a deployed rule before it can page anyone, then promote it.

A shadow rule runs on the live manager at Wazuh level 3 in group ``vigil_shadow``. Wazuh
stores level-3 alerts in the indexer (its default ``log_alert_level`` is 3), but Vigil
reads only alerts at ``min_rule_level`` 7 and up, so a shadow hit never becomes a Vigil
finding or a notification. Shadow rules cannot hide stock alerts either: Wazuh tries
stock rules first, and CI's logtest shows any event a stock rule wins.

``shadow-report`` counts each shadow rule's hits per day over the last ``--days`` days
from ``wazuh-alerts-4.x-*``, with the top process images behind them, and says whether
it looks ready. Any hit in shadow is a probable false positive unless you can tie it to
a test you ran or a real incident.

``promote NAME`` opens a pull request (never a direct change) that sets the rule's
Sigma ``status`` to ``stable``, which raises its Wazuh level to its Sigma level. You
review and merge it; the next deploy run makes it live. Demoting is the same edit back
to ``experimental``, or ``git revert``.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import REPO, convert, gitops, rules
from .deploy import _load_env

INDEX = "wazuh-alerts-4.x-*"


def days_in_shadow(det: rules.Detection) -> Optional[float]:
    """Days since the rule file first reached main (its first commit on origin/main)."""
    rel = det.path.relative_to(REPO)
    out = (
        subprocess.run(
            ["git", "-C", str(REPO), "log", "origin/main", "--diff-filter=A", "--format=%cI", "--", str(rel)],
            capture_output=True,
            text=True,
        )
        .stdout.strip()
        .splitlines()
    )
    if not out:
        return None
    added = dt.datetime.fromisoformat(out[-1])
    return (dt.datetime.now(dt.timezone.utc) - added).total_seconds() / 86400


def rule_ids(det: rules.Detection) -> List[str]:
    used = convert.ids_used(det)
    return [str(i) for i in used] if used else ([str(det.rule_id)] if det.rule_id else [])


def query(ids: List[str], days: int) -> Dict[str, Any]:
    return {
        "size": 0,
        "query": {
            "bool": {
                "filter": [
                    {"terms": {"rule.id": ids}},
                    {"range": {"timestamp": {"gte": f"now-{days}d"}}},
                ]
            }
        },
        "aggs": {
            "per_day": {"date_histogram": {"field": "timestamp", "calendar_interval": "day"}},
            "images": {"terms": {"field": "data.win.eventdata.image", "size": 5}},
        },
    }


def search(
    url: str, user: str, password: str, ca_file: Optional[str], body: Dict[str, Any]
) -> Dict[str, Any]:
    context = ssl.create_default_context(cafile=ca_file)
    basic = base64.b64encode(f"{user}:{password}".encode()).decode()
    request = urllib.request.Request(
        f"{url.rstrip('/')}/{INDEX}/_search",
        data=json.dumps(body).encode(),
        method="POST",
        headers={"Authorization": f"Basic {basic}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(
        request, context=context, timeout=60
    ) as response:  # nosec B310: operator-set URL
        return json.loads(response.read())


def verdict(hits: int, days: Optional[float], min_days: int, max_per_day: float) -> str:
    if days is None:
        return "not on main yet"
    if days < min_days:
        return f"wait: {days:.1f} of {min_days} days in shadow"
    per_day = hits / max(days, 1)
    if per_day > max_per_day:
        return f"too noisy: {per_day:.1f} hits a day (limit {max_per_day}); tune it before promoting"
    if hits == 0:
        return "ready (quiet: no hits; CI showed it fires on the known-bad events)"
    return f"ready if every hit is explained ({hits} hits, {per_day:.1f} a day)"


def report(args: argparse.Namespace) -> List[Dict[str, Any]]:
    env = _load_env(args.env_file)
    url = args.indexer or env.get("WAZUH_INDEXER_URL")
    user, password = env.get("WAZUH_INDEXER_USER"), env.get("WAZUH_INDEXER_PASSWORD")
    ca_file = args.ca_file or env.get("WAZUH_CA_FILE") or None
    if not (url and user and password):
        raise SystemExit(
            "set WAZUH_INDEXER_URL, WAZUH_INDEXER_USER and WAZUH_INDEXER_PASSWORD in the env file"
        )
    rows = []
    for det in rules.load_all(args.names or None):
        if det.stage != "shadow":
            continue
        ids = rule_ids(det)
        result = search(url, user, password, ca_file, query(ids, args.days))
        hits = int(((result.get("hits") or {}).get("total") or {}).get("value") or 0)
        aggs = result.get("aggregations") or {}
        per_day = {
            b["key_as_string"][:10]: b["doc_count"] for b in (aggs.get("per_day") or {}).get("buckets", [])
        }
        images = {b["key"]: b["doc_count"] for b in (aggs.get("images") or {}).get("buckets", [])}
        days = days_in_shadow(det)
        rows.append(
            {
                "name": det.name,
                "ids": ids,
                "hits": hits,
                "per_day": per_day,
                "top_images": images,
                "days_in_shadow": None if days is None else round(days, 1),
                "verdict": verdict(hits, days, args.min_days, args.max_per_day),
            }
        )
    return rows


def cmd_report(args: argparse.Namespace) -> int:
    rows = report(args)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("no rules in shadow")
    for row in rows:
        print(
            f"{row['name']} (rules {', '.join(row['ids'])}): {row['hits']} hits in {args.days} days; {row['verdict']}"
        )
        for day, count in row["per_day"].items():
            print(f"    {day}: {count}")
        for image, count in row["top_images"].items():
            print(f"    top image: {image} ({count})")
    return 0


_STATUS = re.compile(r"^status:\s*\S+\s*$", re.MULTILINE)


def cmd_promote(args: argparse.Namespace) -> int:
    det = rules.load(rules.RULES_DIR / f"{args.name}.yml")
    if det.stage != "shadow":
        print(f"{det.name} is {det.stage}, not in shadow")
        return 1
    evidence = ""
    if args.indexer or Path(args.env_file).expanduser().exists():
        try:
            args.names = [det.name]
            rows = report(args)
            evidence = json.dumps(rows[0], indent=2) if rows else ""
        except (SystemExit, OSError, urllib.error.URLError) as exc:
            evidence = f"(shadow numbers not read: {exc})"
    branch = gitops.safe_branch(f"promote-{det.name.replace('_', '-')}")
    path = gitops.worktree(branch, args.remote, args.base)
    try:
        target = path / "lab" / "detections" / "rules" / f"{det.name}.yml"
        text = target.read_text(encoding="utf-8")
        if not _STATUS.search(text):
            raise SystemExit("the rule has no 'status:' line to change")
        target.write_text(_STATUS.sub("status: stable", text, count=1), encoding="utf-8")
        subprocess.run(
            [sys.executable, "-m", "vigil_detect", "convert", det.name],
            cwd=path / "lab" / "detections",
            check=True,
        )
        title = f"Promote detection to live: {det.doc.get('title') or det.name}"
        commit = gitops.commit(path, f"{title}\n\nShadow to live: status experimental -> stable.")
        if args.no_pr:
            print(f"committed {commit[:12]} on {branch} (not pushed: --no-pr)")
            print(
                subprocess.run(
                    ["git", "show", "--stat", "HEAD"], cwd=path, capture_output=True, text=True
                ).stdout
            )
            return 0
        gitops.push(path, args.remote, branch)
        body = "\n".join(
            [
                f"Moves `{det.name}` from **shadow** (Wazuh level 3) to **live** (level from its Sigma `level`: "
                f"{det.doc.get('level')}). After merge, the next deploy run raises its level and Vigil starts reading its alerts.",
                "",
                "## Shadow results",
                "```json",
                evidence or "(not measured here: run shadow-report on the lab host and paste it)",
                "```",
                "",
                "- [ ] Every shadow hit is explained (a test you ran, or a real incident).",
                "- [ ] Hits a day at live level are acceptable for whoever gets paged.",
            ]
        )
        print(gitops.open_pull_request(args.remote, branch, args.base, title, body, draft=False))
        return 0
    finally:
        gitops.remove_worktree(path)


def add_parser(sub) -> None:
    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--env-file",
            default="~/.config/vigil-detect/indexer.env",
            help="WAZUH_INDEXER_URL, WAZUH_INDEXER_USER, WAZUH_INDEXER_PASSWORD (chmod 600)",
        )
        p.add_argument("--indexer", help="indexer URL, e.g. https://localhost:9200")
        p.add_argument("--ca-file")
        p.add_argument("--days", type=int, default=7)
        p.add_argument("--min-days", type=int, default=7)
        p.add_argument("--max-per-day", type=float, default=5.0)

    p = sub.add_parser("shadow-report", help="hits per shadow rule, and whether it is ready")
    p.add_argument("names", nargs="*")
    p.add_argument("--json", action="store_true")
    common(p)
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("promote", help="open a PR that moves a shadow rule to live")
    p.add_argument("name")
    p.add_argument("--remote", default="origin")
    p.add_argument("--base", default="main")
    p.add_argument("--no-pr", action="store_true", help="commit on the branch but do not push or open a PR")
    common(p)
    p.set_defaults(func=cmd_promote, names=None)
