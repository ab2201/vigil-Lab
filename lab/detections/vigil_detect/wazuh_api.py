"""A small client for the Wazuh server API (port 55000), standard library only.

Used two ways:

- **Test sandbox** (CI and your laptop): a throwaway ``wazuh/wazuh-manager`` container.
  Rule files are uploaded and every test event is replayed through ``/logtest``, so the
  real Wazuh engine says which rule each event ends on. Nothing touches your manager.
- **Deploy** (your lab host only): uploads the generated rule file to your manager, asks the
  manager to validate its configuration, and restarts it. Runs with a dedicated API user.

Vigil's own Wazuh client (``core.integrations.wazuh.client``) is read-only by design and
needs Vigil's runtime, so this one is separate and only as wide as these two jobs.
"""

from __future__ import annotations

import base64
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from . import escaping

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class WazuhAPIError(RuntimeError):
    pass


class WazuhAPI:
    def __init__(
        self,
        url: str,
        user: str,
        password: str,
        ca_file: Optional[str] = None,
        insecure_localhost: bool = False,
        timeout: float = 30,
    ):
        self.url = url.rstrip("/")
        self.user = user
        self.password = password
        self.timeout = timeout
        host = urllib.parse.urlparse(self.url).hostname or ""
        if insecure_localhost:
            # A throwaway test container has a self-signed certificate. Skipping the check
            # is allowed only for an API on this machine, never across a network.
            if host not in LOCAL_HOSTS:
                raise WazuhAPIError("--insecure-localhost is only allowed for localhost")
            self.ssl = ssl._create_unverified_context()  # nosec B323: localhost test container only
        else:
            self.ssl = ssl.create_default_context(cafile=ca_file)
        self.token: Optional[str] = None

    # -- plumbing ------------------------------------------------------------------

    def _request(
        self,
        method: str,
        path: str,
        body: Any = None,
        params: Optional[Dict[str, str]] = None,
        content_type: str = "application/json",
        auth: bool = True,
        raw: bool = False,
        retry_auth: bool = True,
    ) -> Any:
        url = self.url + path + ("?" + urllib.parse.urlencode(params) if params else "")
        headers = {"Content-Type": content_type}
        if auth:
            headers["Authorization"] = f"Bearer {self.login()}"
        data = None
        if body is not None:
            data = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(
                request, context=self.ssl, timeout=self.timeout
            ) as response:  # nosec B310
                text = response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            if exc.code == 401 and auth and retry_auth:
                # Wazuh revokes tokens when security settings change or the API restarts.
                self.token = None
                return self._request(method, path, body, params, content_type, auth, raw, retry_auth=False)
            raise WazuhAPIError(f"{method} {path}: HTTP {exc.code}: {detail}") from None
        except urllib.error.URLError as exc:
            raise WazuhAPIError(f"{method} {path}: {exc.reason}") from None
        if raw:
            return text
        payload = json.loads(text) if text else {}
        if isinstance(payload, dict) and payload.get("error") not in (0, None):
            raise WazuhAPIError(f"{method} {path}: {json.dumps(payload)[:500]}")
        return payload

    def login(self, tries: int = 10) -> str:
        """A token for the API. A manager that is still starting answers 500 or not at
        all for a little while, so those are retried; a wrong password is not."""
        if self.token:
            return self.token
        basic = base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
        last = ""
        for attempt in range(tries):
            request = urllib.request.Request(
                self.url + "/security/user/authenticate?raw=true",
                method="POST",
                headers={"Authorization": f"Basic {basic}"},
            )
            try:
                with urllib.request.urlopen(
                    request, context=self.ssl, timeout=self.timeout
                ) as response:  # nosec B310
                    self.token = response.read().decode("utf-8").strip()
                    return self.token
            except urllib.error.HTTPError as exc:
                if exc.code < 500:
                    raise WazuhAPIError(f"login refused: HTTP {exc.code}") from None
                last = f"HTTP {exc.code}"
            except urllib.error.URLError as exc:
                last = str(exc.reason)
            if attempt + 1 < tries:
                time.sleep(3)
        raise WazuhAPIError(f"cannot log in to {self.url}: {last}")

    def wait_ready(self, seconds: float = 180) -> None:
        deadline = time.monotonic() + seconds
        last = ""
        while time.monotonic() < deadline:
            try:
                self.token = None
                self.login(tries=1)
                status = self._request("GET", "/manager/status")
                daemons = ((status.get("data") or {}).get("affected_items") or [{}])[0]
                if daemons.get("wazuh-analysisd", "running") == "running":
                    return
                last = "wazuh-analysisd is not running yet"
            except (WazuhAPIError, OSError) as exc:
                last = str(exc)
            time.sleep(3)
        raise WazuhAPIError(f"the Wazuh API did not come up in {seconds:.0f}s: {last}")

    # -- rule files ---------------------------------------------------------------------

    def get_rule_file(self, name: str) -> Optional[str]:
        """The file's text, or None when the manager has no such file."""
        try:
            text = self._request("GET", f"/rules/files/{name}", params={"raw": "true"}, raw=True)
        except WazuhAPIError as exc:
            if "HTTP 404" in str(exc) or "1415" in str(exc):
                return None
            raise
        # Even with raw=true, Wazuh reports a file it can't return as HTTP 200 with a JSON
        # body. A rule file is XML, so it never parses as JSON.
        try:
            payload = json.loads(text)
        except ValueError:
            return text
        failed = ((payload.get("data") or {}).get("failed_items")) or []
        if any((item.get("error") or {}).get("code") == 1415 for item in failed):  # file not found
            return None
        raise WazuhAPIError(f"GET /rules/files/{name}: {text[:500]}")

    def put_rule_file(self, name: str, xml: str) -> None:
        payload = self._request(
            "PUT",
            f"/rules/files/{name}",
            body=xml,
            params={"overwrite": "true"},
            content_type="application/octet-stream",
        )
        failed = ((payload.get("data") or {}).get("failed_items")) or []
        if failed:
            raise WazuhAPIError(f"the manager refused {name}: {json.dumps(failed)[:500]}")

    def delete_rule_file(self, name: str) -> None:
        self._request("DELETE", f"/rules/files/{name}")

    def validate(self) -> Optional[str]:
        """None when the manager accepts its configuration and rules, else the reason."""
        try:
            payload = self._request("GET", "/manager/configuration/validation")
        except WazuhAPIError as exc:
            # The manager reports a bad rule file as a failed validation (error code 1908).
            return str(exc)
        for item in (payload.get("data") or {}).get("affected_items") or []:
            if item.get("status") != "OK":
                return json.dumps(item)[:800]
        failed = (payload.get("data") or {}).get("failed_items") or []
        return json.dumps(failed)[:800] if failed else None

    def restart(self) -> None:
        self._request("PUT", "/manager/restart")

    def loaded_rule_ids(self, ids: List[int]) -> List[int]:
        if not ids:
            return []
        payload = self._request("GET", "/rules", params={"rule_ids": ",".join(map(str, ids)), "limit": "500"})
        return sorted(int(r["id"]) for r in (payload.get("data") or {}).get("affected_items") or [])

    # -- logtest --------------------------------------------------------------------------

    def logtest(self, events: List[Dict[str, Any]], location: str = "EventChannel") -> List[Dict[str, Any]]:
        """Replay each event (Wazuh's decoded JSON, as under ``data`` in an alert) through
        one logtest session, escaped as a live manager sees them. Returns each event's final rule: id, level, description, groups."""
        token: Optional[str] = None
        results: List[Dict[str, Any]] = []
        try:
            for event in events:
                body: Dict[str, Any] = {
                    "event": json.dumps(escaping.live(event)),
                    "log_format": "json",
                    "location": location,
                }
                if token:
                    body["token"] = token
                payload = self._request("PUT", "/logtest", body=body)
                data = payload.get("data") or {}
                token = token or data.get("token")
                rule = (data.get("output") or {}).get("rule") or {}
                results.append(
                    {
                        "id": str(rule.get("id") or ""),
                        "level": rule.get("level"),
                        "description": rule.get("description") or "",
                        "groups": rule.get("groups") or [],
                    }
                )
        finally:
            if token:
                try:
                    self._request("DELETE", f"/logtest/sessions/{token}")
                except WazuhAPIError:
                    pass
        return results
