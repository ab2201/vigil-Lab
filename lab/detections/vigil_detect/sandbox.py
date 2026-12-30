"""Replay test events through a throwaway Wazuh manager with ``wazuh-logtest``.

``up`` starts ``wazuh/wazuh-manager`` (the same release as the lab) in Docker with its
API on localhost only; ``run`` uploads every rule file and replays every test event;
``down`` removes the container. CI does all three; on your laptop you can leave it up.

One adjustment makes logtest see Windows events as the live manager does. A Windows
agent sends events on a separate internal queue that Wazuh decodes as
``windows_eventchannel``; logtest has no way to send on that queue, so the same JSON
arrives decoded as ``json`` and the stock Windows root rule (60000) never matches.
``prepare`` edits rule 60000 inside the throwaway container to accept the ``json``
decoder and restarts it, so the stock Windows and Sysmon rules (and ours under them)
are evaluated as on the live manager. This is the workaround Wazuh's own team suggests
on their mailing list. (An ``overwrite="yes"`` rule uploaded over the API was tried
first; logtest on 4.14.6 does not apply it.) **This edit only ever happens inside the
throwaway sandbox container, never on your manager.**
"""

from __future__ import annotations

import shutil
import subprocess
import time
from typing import Any, Dict, List

from . import rules
from .wazuh_api import WazuhAPI

IMAGE = "wazuh/wazuh-manager:4.14.6"
CONTAINER = "vigil-detect-sandbox"
# Not 55000: on the lab host the live Wazuh manager already listens there, and the sandbox
# must never be confused with it.
PORT = 55900
SANDBOX_USER = "wazuh"
# The image's documented default API login. The sandbox is throwaway and listens on
# 127.0.0.1 only; this is not a secret and never your manager's password.
SANDBOX_PASSWORD = "wazuh"  # nosec B105

RULES_FILE = "vigil_detections.xml"
STOCK_WINDOWS = "/var/ossec/ruleset/rules/0575-win-base_rules.xml"
PATCH = (
    # Within rule 60000 only (its first lines): decode as json, drop the category check.
    f"sed -i '/<rule id=\"60000\"/,/<\\/rule>/{{s#<decoded_as>windows_eventchannel</decoded_as>#<decoded_as>json</decoded_as>#;/<category>ossec<\\/category>/d}}' {STOCK_WINDOWS}"
    f" && grep -q '<decoded_as>json</decoded_as>' {STOCK_WINDOWS}"
)

API_CONFIG = "/var/ossec/api/configuration/api.yaml"
# The API answers 300 requests a minute by default and every test event is one request.
# Raised in the throwaway container only, or a full run stops halfway with HTTP 429.
API_LIMIT = f"printf '\\naccess:\\n  max_request_per_minute: 100000\\n' >> {API_CONFIG}"


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    if not shutil.which("docker"):
        raise RuntimeError("docker is not installed or not on PATH")
    return subprocess.run(["docker", *args], check=check, capture_output=True, text=True)


def up(image: str = IMAGE, port: int = PORT) -> None:
    running = docker("ps", "-q", "--filter", f"name=^{CONTAINER}$", check=False).stdout.strip()
    if running:
        return
    docker("rm", "-f", CONTAINER, check=False)
    docker("run", "-d", "--name", CONTAINER, "-p", f"127.0.0.1:{port}:55000", image)


def down() -> None:
    docker("rm", "-f", CONTAINER, check=False)


def client(port: int = PORT) -> WazuhAPI:
    return WazuhAPI(f"https://localhost:{port}", SANDBOX_USER, SANDBOX_PASSWORD, insecure_localhost=True)


def prepare(api: WazuhAPI, wait: float = 240) -> None:
    """Make the sandbox decode Windows events as the live manager does (see above), once."""
    done = docker("exec", CONTAINER, "grep", "-c", "vigil-sandbox-patched", STOCK_WINDOWS, check=False)
    if done.stdout.strip() not in ("", "0"):
        return
    marker = f"echo '<!-- vigil-sandbox-patched -->' >> {STOCK_WINDOWS}"
    docker("exec", CONTAINER, "sh", "-c", f"{PATCH} && {API_LIMIT} && {marker}")
    # Not api.restart(): that leaves the API itself running with its old limit.
    docker("exec", CONTAINER, "/var/ossec/bin/wazuh-control", "restart")
    api.token = None
    time.sleep(10)
    api.wait_ready(wait)


def load_rules(api: WazuhAPI, rule_files: Dict[str, str]) -> None:
    """Upload our combined rule file. Each new logtest session reads it fresh."""
    api.put_rule_file(RULES_FILE, "\n".join(rule_files[k] for k in sorted(rule_files)))


def ready(port: int = PORT, wait: float = 240, start: bool = False) -> WazuhAPI:
    """A sandbox that is up, patched and holding the repo's current rules."""
    if start:
        up(port=port)
    api = client(port)
    api.wait_ready(wait)
    prepare(api, wait)
    dets = [d for d in rules.load_all() if d.stage != "off" and d.xml_path.exists()]
    load_rules(api, {d.name: d.xml_path.read_text(encoding="utf-8") for d in dets})
    return api


def replay(api: WazuhAPI, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return api.logtest(events)
