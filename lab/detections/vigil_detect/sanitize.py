"""Strip lab-specific names from a real event before it goes into a public repository.

A missed alert from your own Wazuh is the best known-bad test event there is, but it
names your machines, accounts and addresses, and vigil-lab is public. This replaces:

- the Windows computer name with ``WORKSTATION01``;
- any value under a key that names a user or account with ``analyst`` (keeping a
  ``DOMAIN\\`` prefix as ``LAB\\``);
- ``C:\\Users\\<name>\\`` in any string with ``C:\\Users\\analyst\\`` (Public and Default stay);
- domain SIDs (S-1-5-21-...) with one fixed fake SID;
- IPv4 addresses outside loopback and the documentation ranges with addresses from
  198.51.100.0/24, the same address always becoming the same replacement.

Domain names, file shares and anything else in free text are not touched, so a person
still reads every event before it merges (the pull request checklist says so).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict

HOST = "WORKSTATION01"
USER = "analyst"
DOMAIN = "LAB"
FAKE_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"

_USER_KEY = re.compile(r"user|account|logon_?name|owner", re.IGNORECASE)
_PROFILE = re.compile(r"(?i)([a-z]:\\+users\\+)(?!public\\|default\\|all users\\)([^\\\"']+)(\\)")
_SID = re.compile(r"S-1-5-21-\d+-\d+-\d+-\d+")
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_KEEP_NETS = [
    ipaddress.ip_network(n)
    for n in ("127.0.0.0/8", "0.0.0.0/32", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]


class Sanitizer:
    def __init__(self) -> None:
        self.addresses: Dict[str, str] = {}

    def _ip(self, match: "re.Match[str]") -> str:
        text = match.group(1)
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            return text
        if any(address in net for net in _KEEP_NETS):
            return text
        if text not in self.addresses:
            self.addresses[text] = f"198.51.100.{10 + len(self.addresses) % 240}"
        return self.addresses[text]

    def text(self, value: str) -> str:
        value = _PROFILE.sub(lambda m: m.group(1) + USER + m.group(3), value)
        value = _SID.sub(FAKE_SID, value)
        return _IPV4.sub(self._ip, value)

    def value(self, key: str, value: Any) -> Any:
        if isinstance(value, dict):
            return {k: self.value(k, v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.value(key, v) for v in value]
        if not isinstance(value, str):
            return value
        if key.lower() == "computer" or key.lower() in ("hostname", "workstationname"):
            return HOST
        if _USER_KEY.search(key) and value and not value.startswith("S-1-"):
            if value.upper().startswith(("NT AUTHORITY\\", "NT SERVICE\\")) or value.upper() in (
                "SYSTEM",
                "LOCAL SERVICE",
                "NETWORK SERVICE",
                "-",
            ):
                return value
            return f"{DOMAIN}\\{USER}" if "\\" in value else USER
        return self.text(value)

    def event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        return {k: self.value(k, v) for k, v in event.items()}


def sanitize(event: Dict[str, Any]) -> Dict[str, Any]:
    return Sanitizer().event(event)
