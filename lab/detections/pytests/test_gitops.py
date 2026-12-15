import pytest

from vigil_detect import gitops


def test_agent_never_pushes_main(tmp_path):
    for branch in ("main", "master", "feature/x"):
        with pytest.raises(gitops.GitError):
            gitops.push(tmp_path, "origin", branch)


@pytest.mark.parametrize("name", ["../main", "a b", "", "x" * 100])
def test_branch_names_are_checked(name):
    with pytest.raises(gitops.GitError):
        gitops.safe_branch(name)


def test_branch_name_shape():
    assert gitops.safe_branch("certutil_download") == "detection/certutil_download"
