"""Test rules by hand: ``test``, ``try`` and ``live-test``.

``check`` is what CI runs. These three answer the questions a person has while writing
a rule, with the same engines, and print one line per event:

- ``test [NAME ...]``: does each rule catch its known-bad events and ignore the rest?
- ``try "COMMAND LINE"``: which rules would fire on this? Nothing is executed: a Sysmon
  "process created" event is built from the text and replayed. ``--event`` takes a real
  alert's JSON instead, and ``--add-to`` saves the event as a permanent test.
- ``live-test NAME``: after deploying, prints a harmless command for you to run on the
  Windows test endpoint, then watches the Wazuh indexer for the alert. It only reads
  the indexer and never runs the command itself.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import ntpath
import re
import sys
import time
import urllib.error
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import checks, rules, sandbox, shadow
from .agent import alert_event
from .deploy import _load_env
from .sanitize import sanitize

ENGINES = {"sigma_replay": "Sigma replay", "wazuh_logtest": "Wazuh engine"}
LABELS = {
    "caught": "ok      caught",
    "covered": "ok      caught by a stock Wazuh rule",
    "quiet": "ok      quiet",
    "missed": "FAILED  not caught",
    "false_alarm": "FAILED  false alarm",
}
GROUPS = (("bad", "Should alert"), ("good", "Should stay quiet"), ("everyday", "Everyday events (shared)"))


# --- test ----------------------------------------------------------------------------------


def describe_result(result: checks.Result, verbose: bool) -> str:
    """One rule's results for a person: every event when verbose, else only problems."""
    lines = [f"{result.name}  ({result.stage}, Wazuh rules {result.ids})"]
    for engine, counts in result.engines.items():
        shown = []
        for kind, heading in GROUPS:
            found = [o for o in counts.outcomes if o["kind"] == kind]
            bad = [o for o in found if o["verdict"] in ("missed", "false_alarm")]
            # Everyday events are many and dull: list only the ones that go wrong.
            listed = found if verbose and kind != "everyday" else bad
            if verbose or bad:
                shown.append(f"    {heading}: {len(found) - len(bad)} of {len(found)} ok")
            for o in listed:
                shown.append(f"      {LABELS[o['verdict']]}: {o['event']}")
                if o["note"]:
                    shown.append(f"              {o['note']}")
        if shown:
            lines += [f"  {ENGINES.get(engine, engine)}", *shown]
    for c in result.checks:
        if c.passed is False:
            lines.append(f"  {'FAILED' if c.blocking else 'note'}  {c.name}{': ' + c.detail if c.detail else ''}")
    totals = []
    for engine, c in result.engines.items():
        text = f"{ENGINES.get(engine, engine)}: caught {c.tp + c.covered} of {c.tp + c.fn + c.covered}"
        text += f", {c.fp} false alarm{'' if c.fp == 1 else 's'}"
        totals.append(text + (f" ({c.covered} by stock Wazuh rules)" if c.covered else ""))
    lines.append(f"  {'PASS' if result.passed else 'FAIL'}  " + "; ".join(totals))
    return "\n".join(lines)


def _wazuh(args: argparse.Namespace) -> Any:
    if not args.wazuh:
        return None
    print("Starting the throwaway Wazuh container (about a minute the first time)...", file=sys.stderr)
    return sandbox.ready(args.sandbox_port, args.sandbox_wait, start=True)


def _sandbox_note(args: argparse.Namespace) -> None:
    if args.wazuh:
        print("\nThe Wazuh test container is still up, so the next run is quick.")
        print("Remove it with: python3 -m vigil_detect sandbox down")


def cmd_test(args: argparse.Namespace) -> int:
    everything = rules.load_all()
    selected = rules.load_all(args.names) if args.names else everything
    results = checks.check_all(selected, everything, _wazuh(args))
    for result in results:
        print(describe_result(result, args.verbose or bool(args.names)) + "\n")
    failed = [r.name for r in results if not r.passed]
    print(f"{len(results) - len(failed)} of {len(results)} rules passed." + (f" Failed: {', '.join(failed)}" if failed else ""))
    _sandbox_note(args)
    return 1 if failed else 0


# --- try -----------------------------------------------------------------------------------

# Where Windows keeps the tools these rules look at, and the name inside the file, which
# stays the same when an attacker renames it. Other programs: use --image and --original-name.
_SYSTEM32 = "C:\\Windows\\System32\\"
_KNOWN = {
    "powershell.exe": (_SYSTEM32 + "WindowsPowerShell\\v1.0\\powershell.exe", "PowerShell.EXE"),
    "pwsh.exe": ("C:\\Program Files\\PowerShell\\7\\pwsh.exe", "pwsh.dll"),
    "certutil.exe": (_SYSTEM32 + "certutil.exe", "CertUtil.exe"),
    "rundll32.exe": (_SYSTEM32 + "rundll32.exe", "RUNDLL32.EXE"),
    "schtasks.exe": (_SYSTEM32 + "schtasks.exe", "schtasks.exe"),
    "cmd.exe": (_SYSTEM32 + "cmd.exe", "Cmd.Exe"),
}
# Sysmon's event id for each Sigma category in logsources.yml.
_SYSMON_IDS = {
    "process_creation": "1",
    "network_connection": "3",
    "image_load": "7",
    "file_event": "11",
    "registry_set": "13",
    "dns_query": "22",
}


def command_event(
    command: str, image: Optional[str] = None, parent: Optional[str] = None, original: Optional[str] = None
) -> Dict[str, Any]:
    """The Sysmon event 1 Wazuh would receive if this command line ran."""
    first = re.match(r'\s*(?:"([^"]+)"|(\S+))', command)
    if not first:
        raise SystemExit("give a command line, in single quotes")
    program = first.group(1) or first.group(2)
    base = ntpath.basename(program).lower()
    if "." not in base:
        base += ".exe"
    known_path, known_original = _KNOWN.get(base, (_SYSTEM32 + base, None))
    data = {
        "commandLine": command,
        "currentDirectory": "C:\\Users\\analyst\\",
        "image": image or (program if "\\" in program else known_path),
        "integrityLevel": "Medium",
        "parentImage": parent or _SYSTEM32 + "cmd.exe",
        "user": "LAB\\analyst",
    }
    if original or known_original:
        data["originalFileName"] = original or known_original
    return {
        "win": {
            "eventdata": data,
            "system": {
                "channel": "Microsoft-Windows-Sysmon/Operational",
                "computer": "WORKSTATION01",
                "eventID": "1",
                "providerName": "Microsoft-Windows-Sysmon",
                "severityValue": "INFORMATION",
            },
        }
    }


def applies(det: rules.Detection, event: Dict[str, Any]) -> bool:
    """Whether the rule reads this kind of event at all. Vigil's replay looks only at the
    fields, so a process rule could otherwise "match" an event of another type."""
    wanted = _SYSMON_IDS.get(str(det.logsource.get("category") or ""))
    if wanted is None:
        return True
    system = event["win"].get("system") or {}
    return str(system.get("eventID")) == wanted and "sysmon" in str(system.get("channel") or "").lower()


def _read_event(source: str) -> Dict[str, Any]:
    text = sys.stdin.read() if source == "-" else Path(source).expanduser().read_text(encoding="utf-8")
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"--event: not one JSON object ({exc.msg}, line {exc.lineno})") from None
    event = alert_event(value) if isinstance(value, dict) else None
    if event is None:
        raise SystemExit("--event: no Windows event (data.win) found in that JSON")
    return event


def add_test(name: str, expect: str, event: Dict[str, Any]) -> Tuple[Path, bool]:
    """Append the event, with lab names removed, to a rule's tests. False: already there."""
    det = rules.load_all([name])[0]
    path = det.tests_dir / ("should_match.jsonl" if expect == "alert" else "should_not_match.jsonl")
    clean = sanitize(event)
    if clean in rules.read_jsonl(path):
        return path, False
    path.parent.mkdir(parents=True, exist_ok=True)
    before = path.read_text(encoding="utf-8") if path.exists() else ""
    gap = "\n" if before and not before.endswith("\n") else ""
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(gap + json.dumps(clean, sort_keys=True) + "\n")
    return path, True


def cmd_try(args: argparse.Namespace) -> int:
    if bool(args.command_line) == bool(args.event):
        raise SystemExit("give a command line in single quotes, or --event FILE")
    if args.add_to and not args.expect:
        raise SystemExit("--add-to needs --expect alert or --expect quiet")
    if args.event:
        event = _read_event(args.event)
    else:
        event = command_event(args.command_line, args.image, args.parent, args.original_name)
    data = event["win"].get("eventdata") or {}
    print("Nothing is run. Testing this event:")
    for label, key in (("command", "commandLine"), ("program", "image"), ("started by", "parentImage")):
        if data.get(key):
            print(f"  {label + ':':<12}{data[key]}")
    if not args.event and "originalFileName" not in data:
        print("  note: built-in program name unknown; set it with --original-name if a rule reads it")
    print()

    dets = [d for d in rules.load_all() if d.stage != "off"]
    hits = [d for d in dets if applies(d, event) and checks.sigma_matches(d, event)]
    for det in hits:
        print(f"ALERT  {det.name}: {det.doc.get('title')} ({det.stage})")
    if not hits:
        print(f"QUIET  none of the {len(dets)} rules match")
    if args.wazuh:
        api = _wazuh(args)
        out = api.logtest([event])[0]
        level = out.get("level") or 0
        if out["id"] and level > 0:
            ours = "vigil_detections" in out["groups"]
            print(f"Wazuh engine: {'our' if ours else 'stock'} rule {out['id']}, level {level}: {out['description']}")
            if hits and not ours:
                print("  Wazuh raises one alert per event, and its own rule wins this one.")
        else:
            print("Wazuh engine: no alert")
        _sandbox_note(args)
    if args.add_to:
        path, added = add_test(args.add_to, args.expect, event)
        where = path.relative_to(rules.DETECTIONS)
        print(f"\n{'Saved to' if added else 'Already in'} {where}. Now run: python3 -m vigil_detect test {args.add_to}")
        if added:
            print("The repo is public: read the saved line for real names before you commit it.")
    return 0


# --- live-test -----------------------------------------------------------------------------


def live_query(ids: List[str], marker: str, since: dt.datetime) -> Dict[str, Any]:
    """Alerts since then from one of our rule ids, or from any rule on the test command.
    The second half finds the case where a stock Wazuh rule won the event."""
    return {
        "size": 20,
        "sort": [{"timestamp": "asc"}],
        "_source": ["timestamp", "rule.id", "rule.level", "rule.description", "data.win.eventdata.commandLine"],
        "query": {
            "bool": {
                "filter": [
                    {"range": {"timestamp": {"gte": since.strftime("%Y-%m-%dT%H:%M:%S.000Z")}}},
                    {"wildcard": {"data.win.eventdata.commandLine": {"value": f"*{marker}*"}}},
                ]
            }
        },
    }


def judge(hits: List[Dict[str, Any]], ids: List[str]) -> Tuple[str, Optional[Dict[str, Any]]]:
    found = [h.get("_source") or {} for h in hits]
    for source in found:
        if str((source.get("rule") or {}).get("id")) in ids:
            return "caught", source
    return ("stock", found[0]) if found else ("nothing", None)


NOT_SEEN = """NOT SEEN after {minutes:g} minutes. Check, in this order:
  1. Windows Security > Protection history. If Defender blocked the command, it was stopped
     before Sysmon could log it. That is Defender working: leave it on, and rely on
     `test {name} --wazuh` for this rule.
  2. Is the rule deployed? Rules reach Wazuh only after a deploy (docs/lab/phase4.md, step 4).
  3. On the endpoint, does Event Viewer > Microsoft-Windows-Sysmon/Operational show the
     command as event 1? If not, Sysmon is not logging it.
  4. If Sysmon has it, is the endpoint's Wazuh agent connected and reading that channel?"""


def cmd_live(args: argparse.Namespace) -> int:
    if not args.name:
        for det in rules.load_all():
            print(f"{det.name}: {'ready' if det.live else 'no live.yml, so no live test'}")
        return 0
    det = rules.load_all([args.name])[0]
    if not det.live:
        raise SystemExit(f"no tests/{det.name}/live.yml: write one (see README, Test a rule by hand)")
    ids = shadow.rule_ids(det)
    url = user = password = ca_file = None
    if not args.show:
        env = _load_env(args.env_file)
        url, user, password = (env.get(f"WAZUH_INDEXER_{k}") for k in ("URL", "USER", "PASSWORD"))
        ca_file = args.ca_file or env.get("WAZUH_CA_FILE") or None
        if not (url and user and password):
            raise SystemExit(f"set up {args.env_file} first (docs/lab/phase4.md, step 8), or use --show")

    def look(since: dt.datetime) -> Tuple[str, Optional[Dict[str, Any]]]:
        body = live_query(ids, det.live["marker"], since)
        return judge(shadow.search(url, user, password, ca_file, body)["hits"]["hits"], ids)

    # A few seconds of slack for clocks that differ between the endpoint and this machine.
    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=5, minutes=args.look_back)
    if not args.show:
        try:
            look(since)  # a wrong password or address should fail before you run anything
        except (urllib.error.URLError, OSError) as exc:
            raise SystemExit(f"cannot search the Wazuh indexer at {url}: {exc}") from None
    print(f"On the Windows TEST endpoint, run this in Command Prompt (cmd, not PowerShell):\n\n  {det.live['command']}\n")
    print(f"What it does: {det.live['harmless']}")
    if det.live.get("cleanup"):
        print(f"Afterwards:   {det.live['cleanup']}")
    print("If Defender blocks it, leave Defender on: the block is a valid result.\n")
    if args.show:
        return 0
    print(f"Watching for up to {args.minutes:g} minutes (Ctrl+C stops)...", flush=True)
    deadline = time.monotonic() + args.minutes * 60
    while True:
        try:
            state, source = look(since)
        except (urllib.error.URLError, OSError) as exc:
            print(f"  search failed, trying again: {exc}")
            state, source = "nothing", None
        if source is not None:
            rule = source["rule"]
            what = f"rule {rule['id']}, level {rule['level']}: {rule['description']} at {source['timestamp']}"
            if state == "caught":
                print(f"CAUGHT by {det.name}, {what}")
            else:
                print(f"CAUGHT BY A STOCK RULE, not {det.name}: {what}")
                print("  Wazuh alerted, but its own rule won the event, or ours is not deployed yet.")
            return 0 if state == "caught" else 1
        if time.monotonic() >= deadline:
            print(NOT_SEEN.format(minutes=args.minutes, name=det.name))
            return 1
        time.sleep(min(5, max(0.1, deadline - time.monotonic())))


def add_parser(sub: Any, sandbox_args: Any) -> None:
    p = sub.add_parser("test", help="test one rule or all of them, with a line per event")
    p.add_argument("names", nargs="*", metavar="NAME")
    p.add_argument("--wazuh", action="store_true", help="also use the real Wazuh engine (needs Docker)")
    p.add_argument("-v", "--verbose", action="store_true", help="list every event (the default for named rules)")
    sandbox_args(p)
    p.set_defaults(func=cmd_test)

    p = sub.add_parser("try", help="which rules would fire on this command line? (nothing is run)")
    p.add_argument("command_line", nargs="?", help="in single quotes")
    p.add_argument("--event", metavar="FILE", help="an alert's JSON instead ('-' reads standard input)")
    p.add_argument("--image", help="full path of the program, if not the usual one")
    p.add_argument("--original-name", help="the program's built-in name (Sysmon OriginalFileName)")
    p.add_argument("--parent", help="full path of the program that started it (default cmd.exe)")
    p.add_argument("--wazuh", action="store_true", help="also ask the real Wazuh engine (needs Docker)")
    p.add_argument("--add-to", metavar="NAME", help="save this event as a permanent test of that rule")
    p.add_argument("--expect", choices=["alert", "quiet"], help="with --add-to: what the rule should do")
    sandbox_args(p)
    p.set_defaults(func=cmd_try)

    p = sub.add_parser("live-test", help="after deploying: trigger a rule safely and watch for the alert")
    p.add_argument("name", nargs="?")
    p.add_argument("--show", action="store_true", help="print the command only; no indexer needed")
    p.add_argument("--minutes", type=float, default=5, help="how long to watch (default 5)")
    p.add_argument("--look-back", type=float, default=0, metavar="MINUTES", help="also count alerts this old")
    p.add_argument("--env-file", default="~/.config/vigil-detect/indexer.env")
    p.add_argument("--ca-file")
    p.set_defaults(func=cmd_live)
