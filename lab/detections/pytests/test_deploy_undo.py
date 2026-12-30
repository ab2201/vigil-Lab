"""A rejected deploy must leave the manager as it was, also when it had no rule file yet."""

import argparse
import json

import pytest

from vigil_detect import deploy
from vigil_detect.wazuh_api import WazuhAPI, WazuhAPIError


def failed(code, message):
    """What Wazuh 4.14 sends, with HTTP 200, when it can't return the file, even for raw=true."""
    item = {"error": {"code": code, "message": message}, "id": [deploy.REMOTE_FILE]}
    data = {"affected_items": [], "total_affected_items": 0, "total_failed_items": 1, "failed_items": [item]}
    return json.dumps({"data": data, "message": "No rule was returned", "error": 1})


MISSING = failed(1415, "Rules file not found: vigil_detections.xml")


def api_answering(monkeypatch, text):
    api = WazuhAPI("https://localhost:55000", "user", "password")
    monkeypatch.setattr(api, "_request", lambda *args, **kwargs: text)
    return api


def test_missing_rule_file_is_none(monkeypatch):
    assert api_answering(monkeypatch, MISSING).get_rule_file(deploy.REMOTE_FILE) is None


def test_rule_file_text_is_returned_unchanged(monkeypatch):
    xml = '<!-- rule 1415 -->\n<group name="a,"></group>\n'
    assert api_answering(monkeypatch, xml).get_rule_file(deploy.REMOTE_FILE) == xml


def test_other_read_errors_stop_the_deploy(monkeypatch):
    api = api_answering(monkeypatch, failed(1414, "Error reading rules file"))
    with pytest.raises(WazuhAPIError, match="1414"):
        api.get_rule_file(deploy.REMOTE_FILE)


@pytest.mark.parametrize("refused_at", ["upload", "validation"])
@pytest.mark.parametrize("before", [None, "<!-- the old rules -->\n"])
def test_rejected_deploy_puts_the_manager_back(monkeypatch, tmp_path, before, refused_at):
    files = {} if before is None else {deploy.REMOTE_FILE: before}

    def request(self, method, path, body=None, **kwargs):
        name = path.rsplit("/", 1)[-1]
        if path == "/manager/configuration/validation":
            raise WazuhAPIError("error 1908")
        assert path.startswith("/rules/files/"), f"a rejected deploy must not call {method} {path}"
        if method == "GET":
            return files.get(name, MISSING)
        if method == "PUT":
            if refused_at == "upload" and body != before:
                # As Wazuh 4.14 does: it restores an old file, but leaves a refused first one.
                files.setdefault(name, body)
                raise WazuhAPIError("error 1113")
            files[name] = body
        else:
            del files[name]
        return {"error": 0}

    monkeypatch.setattr(WazuhAPI, "_request", request)
    monkeypatch.setattr(deploy, "_git", lambda *args: "abc123")
    monkeypatch.setattr(deploy, "STATE_DIR", tmp_path)
    monkeypatch.setenv("WAZUH_DEPLOY_USER", "user")
    monkeypatch.setenv("WAZUH_DEPLOY_PASSWORD", "password")
    args = argparse.Namespace(
        env_file=None, url=None, ca_file=None, insecure_localhost=False, dry_run=False, allow_any_commit=True
    )

    assert deploy.cmd_deploy(args) == 1
    assert files == ({} if before is None else {deploy.REMOTE_FILE: before})
    assert json.loads((tmp_path / "deploys.jsonl").read_text())["result"] == "rejected"
    assert (tmp_path / "previous_vigil_detections.xml").exists() == (before is not None)
