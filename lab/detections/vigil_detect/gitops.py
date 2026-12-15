"""Git and GitHub steps for the agent: a branch of its own, a commit, a pull request.

The agent never writes to ``main``. It works in a separate git worktree (a second
checkout of the same repository in a temporary folder, so your own working copy is not
touched), on a branch named ``detection/<name>`` cut from ``origin/main``, and pushes
only that branch with an explicit refspec. Protect ``main`` on GitHub as well (runbook),
so even a bug here could not push to it.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from . import REPO

BRANCH_PREFIX = "detection/"
_REMOTE = re.compile(r"github\.com[:/]+([^/]+)/([^/]+?)(?:\.git)?/?$")


class GitError(RuntimeError):
    pass


def git(*args: str, cwd: Path = REPO, check: bool = True) -> str:
    done = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if check and done.returncode != 0:
        raise GitError(f"git {' '.join(args)}: {done.stderr.strip() or done.stdout.strip()}")
    return done.stdout.strip()


def safe_branch(name: str) -> str:
    branch = BRANCH_PREFIX + name
    if not re.fullmatch(r"detection/[a-z0-9][a-z0-9_\-]{2,80}", branch):
        raise GitError(f"refusing branch name {branch!r}")
    return branch


def branch_exists(branch: str, remote: str) -> bool:
    local = git("branch", "--list", branch)
    remote_ref = git("ls-remote", "--heads", remote, branch, check=False)
    return bool(local or remote_ref)


def free_branch(name: str, remote: str) -> Tuple[str, str]:
    """(rule name, branch) with a numeric suffix if the branch is taken."""
    candidate = name
    for n in range(2, 50):
        if not branch_exists(safe_branch(candidate), remote):
            return candidate, safe_branch(candidate)
        candidate = f"{name}_{n}"
    raise GitError(f"no free branch name for {name}")


def worktree(branch: str, remote: str, base: str) -> Path:
    git("fetch", "--quiet", remote, base)
    path = Path(tempfile.mkdtemp(prefix="vigil-detect-"))
    git("worktree", "add", "--quiet", "-b", branch, str(path), f"{remote}/{base}")
    return path


def remove_worktree(path: Path, branch: Optional[str] = None, delete_branch: bool = False) -> None:
    git("worktree", "remove", "--force", str(path), check=False)
    shutil.rmtree(path, ignore_errors=True)
    if delete_branch and branch:
        git("branch", "-D", branch, check=False)


def commit(path: Path, message: str) -> str:
    git("add", "lab/detections", cwd=path)
    git("commit", "--quiet", "-m", message, cwd=path)
    return git("rev-parse", "HEAD", cwd=path)


def push(path: Path, remote: str, branch: str) -> None:
    if not branch.startswith(BRANCH_PREFIX) or branch in ("main", "master"):
        raise GitError(f"refusing to push {branch!r}: the agent pushes detection/ branches only")
    # Explicit refspec: push this commit to this branch and nothing else, never forced.
    git("push", remote, f"HEAD:refs/heads/{branch}", cwd=path)


def owner_repo(remote: str) -> Tuple[str, str]:
    url = git("remote", "get-url", remote)
    match = _REMOTE.search(url)
    if not match:
        raise GitError(f"remote {remote} is not a github.com repository: cannot open a pull request")
    return match.group(1), match.group(2)


def open_pull_request(remote: str, branch: str, base: str, title: str, body: str, draft: bool) -> str:
    """Open the PR with the REST API (token in GITHUB_TOKEN or GH_TOKEN), else ``gh api``."""
    owner, repo = owner_repo(remote)
    payload: Dict[str, Any] = {"title": title, "head": branch, "base": base, "body": body, "draft": draft}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        request = urllib.request.Request(
            f"https://api.github.com/repos/{owner}/{repo}/pulls",
            data=json.dumps(payload).encode(),
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:  # nosec B310: fixed https URL
                return json.loads(response.read())["html_url"]
        except urllib.error.HTTPError as exc:
            raise GitError(f"GitHub refused the pull request: HTTP {exc.code} {exc.read()[:300]!r}") from None
    if shutil.which("gh"):
        args = [
            "gh",
            "api",
            f"repos/{owner}/{repo}/pulls",
            "-X",
            "POST",
            "-f",
            f"title={title}",
            "-f",
            f"head={branch}",
            "-f",
            f"base={base}",
            "-f",
            f"body={body}",
            "-F",
            f"draft={'true' if draft else 'false'}",
            "--jq",
            ".html_url",
        ]
        done = subprocess.run(args, capture_output=True, text=True)
        if done.returncode != 0:
            raise GitError(f"gh api: {done.stderr.strip()}")
        return done.stdout.strip()
    raise GitError("set GITHUB_TOKEN (a fine-grained token with pull request write) or install gh")
