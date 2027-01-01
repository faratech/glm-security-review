"""Tests for push-range review, using real git repositories."""

import os
import subprocess
from unittest.mock import Mock, patch

import pytest

from claudecode.change_source import EMPTY_TREE, ChangeSourceError, already_reviewed_in_prs, load_push_change, local_diff

ZERO = "0" * 40


def git(repo, *args):
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
           "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@x", "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@x"}
    return subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "r"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    shas = []
    for i in range(3):
        (root / f"f{i}.py").write_text(f"v = {i}\n")
        git(root, "add", ".")
        git(root, "commit", "-q", "-m", f"commit {i}")
        shas.append(git(root, "rev-parse", "HEAD"))
    return root, shas


def test_range_covers_every_pushed_commit(repo):
    root, (a, b, c) = repo
    change = load_push_change(root, a, c, "o/r", "me")
    assert [f["filename"] for f in change.data["files"]] == ["f1.py", "f2.py"]
    assert "+v = 1" in change.diff and "+v = 2" in change.diff and "+v = 0" not in change.diff
    assert sorted(change.commits) == sorted([b, c])
    assert change.data["additions"] == 2 and change.data["changed_files"] == 2
    assert change.notes == []


@pytest.mark.parametrize("before", [ZERO, "d" * 40])
def test_unknown_before_reviews_head_and_says_so(repo, before):
    root, (_, _, c) = repo
    change = load_push_change(root, before, c, "o/r", "me")
    assert [f["filename"] for f in change.data["files"]] == ["f2.py"]
    assert change.commits == [c] and change.notes


def test_root_commit(repo):
    root, (a, _, _) = repo
    change = load_push_change(root, ZERO, a, "o/r", "me")
    assert [f["filename"] for f in change.data["files"]] == ["f0.py"]


def test_shallow_clone_is_an_error_not_a_wrong_answer(repo, tmp_path):
    root, (a, _, c) = repo
    git(tmp_path, "clone", "-q", "--depth", "1", f"file://{root}", "shallow")
    with pytest.raises(ChangeSourceError, match="fetch-depth: 0"):
        load_push_change(tmp_path / "shallow", a, c, "o/r", "me")


def test_rewritten_history_uses_merge_base(repo):
    root, (_, b, c) = repo
    git(root, "checkout", "-q", "-b", "other", b)
    (root / "new.py").write_text("n = 1\n")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "rewrite")
    change = load_push_change(root, c, git(root, "rev-parse", "HEAD"), "o/r", "me")
    assert [f["filename"] for f in change.data["files"]] == ["new.py"]


def test_arguments_cannot_become_git_options(repo):
    with pytest.raises(ChangeSourceError):
        load_push_change(repo[0], "--output=/tmp/x", repo[1][2], "o/r", "me")


def test_local_diff_uses_merge_base(repo):
    root, (a, _, c) = repo
    assert "+v = 2" in local_diff(root, a, c)


PR = {"merged_at": "2027-01-01", "base": {"ref": "main"}, "head": {"sha": "h", "repo": {"full_name": "o/r"}}, "user": {"login": "me"}}


def reviewed(*pulls_per_commit, succeeded=True):
    client = Mock()
    client.review_succeeded.return_value = succeeded
    client.get_commit_pulls.side_effect = list(pulls_per_commit)
    return already_reviewed_in_prs(client, "o/r", [str(i) for i in range(len(pulls_per_commit))], "main")


@pytest.mark.parametrize("pulls,expected", [
    ([[PR], [PR]], True),
    ([[PR], []], False),                                                     # one direct commit
    ([[{**PR, "head": {"repo": {"full_name": "x/r"}}}]], False),             # fork PRs were skipped
    ([[{**PR, "head": {"repo": None}}]], False),                             # deleted fork
    ([[{**PR, "user": {"login": "dependabot[bot]"}}]], False),               # Dependabot PRs were skipped
    ([[{**PR, "merged_at": None}]], False),
    ([[{**PR, "base": {"ref": "dev"}}]], False),
    ([RuntimeError("api down")], False),
    ([], False),
])
def test_only_reviewed_prs_are_skipped(pulls, expected):
    assert reviewed(*pulls) is expected


def test_merged_pr_whose_review_failed_is_not_skipped():
    assert reviewed([PR], succeeded=False) is False


def test_very_long_pushes_are_reviewed_without_lookups():
    client = Mock()
    assert already_reviewed_in_prs(client, "o/r", ["x"] * 500, "main") is False
    client.get_commit_pulls.assert_not_called()


@pytest.mark.parametrize("rule", ["* -diff", "* binary"])
def test_gitattributes_cannot_blank_the_diff(repo, rule):
    root, (_, _, c) = repo
    (root / ".gitattributes").write_text(f"{rule}\n")
    (root / "backdoor.py").write_text("evil = 1\n")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "hide")
    change = load_push_change(root, c, git(root, "rev-parse", "HEAD"), "o/r", "me")
    assert "+evil = 1" in change.diff and change.data["additions"] == 2


def test_empty_tree_reviews_the_whole_repository(repo):
    root, shas = repo
    change = load_push_change(root, EMPTY_TREE, shas[-1], "o/r", "me")
    assert len(change.data["files"]) == 3 and sorted(change.commits) == sorted(shas)
    assert change.notes == []
