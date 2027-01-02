"""Tests for scripts/nightly_range.py against a real git repository, with the gh CLI faked."""

import importlib.util
import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / 'scripts/nightly_range.py'
spec = importlib.util.spec_from_file_location('nightly_range', SCRIPT)
nightly = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nightly)

GONE = 'f' * 40


@pytest.fixture
def repo(tmp_path):
    """Three commits, all claiming to be years old, so any use of commit dates shows up."""
    env = {**os.environ, 'GIT_AUTHOR_DATE': '2020-01-01T12:00:00Z', 'GIT_COMMITTER_DATE': '2020-01-01T12:00:00Z',
           'GIT_CONFIG_GLOBAL': '/dev/null'}

    def git(*args):
        return subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@t', *args], cwd=tmp_path, env=env,
                              check=True, capture_output=True, text=True).stdout.strip()
    git('init', '-q')
    shas = []
    for name in 'abc':
        git('commit', '-q', '--allow-empty', '-m', name)
        shas.append(git('rev-parse', 'HEAD'))
    return tmp_path, shas


def run(sha, conclusion=None, day=7, event='schedule'):
    return {'event': event, 'conclusion': conclusion, 'head_sha': sha, 'created_at': f'2027-01-0{day}T05:00:00Z'}


def pushed(*shas_and_days):
    """Push records, newest first, from (sha, day) pairs given oldest first."""
    before, records = '0' * 40, []
    for sha, day in shas_and_days:
        records.insert(0, {'timestamp': f'2027-01-0{day}T12:00:00Z', 'before': before, 'after': sha})
        before = sha
    return records


def start(repo, runs, pushes=(), added=7):
    path, shas = repo
    return nightly.find_start(shas[-1], runs, f'2027-01-0{added}T00:00:00.000-05:00', lambda: list(pushes),
                              lambda old, new: nightly.merge_base(path, 'me/app', old, new))


@pytest.fixture
def compare(monkeypatch):
    """Sets what GitHub's compare API answers."""
    def set_answer(code, out='', err=''):
        monkeypatch.setattr(nightly, 'gh_api', lambda *a: subprocess.CompletedProcess(['gh'], code, out, err))
    return set_answer


def test_starts_from_the_last_success_even_after_failed_nights(repo):
    _, (a, b, c) = repo
    assert start(repo, [run(c), run(b, 'failure', 6), run(a, 'success', 5)]) == a


def test_nothing_new(repo):
    _, (a, b, c) = repo
    assert start(repo, [run(c), run(c, 'success', 6)]) is None


def test_first_run_covers_the_day_before_the_workflow_was_added(repo):
    _, (a, b, c) = repo
    assert start(repo, [run(c)], pushed((a, 1), (b, 5), (c, 6))) == b


def test_new_push_of_old_commits_is_reviewed(repo):
    _, (a, b, c) = repo
    assert start(repo, [run(c)], pushed((a, 1), (c, 7))) == a


def test_dropped_first_run_does_not_move_the_window(repo):
    _, (a, b, c) = repo
    assert start(repo, [run(c, day=9)], pushed((a, 1), (b, 5), (c, 8)), added=5) == a


def test_failed_first_run_is_not_forgotten(repo):
    _, (a, b, c) = repo
    assert start(repo, [run(c), run(b, 'failure', 6)], pushed((a, 1), (b, 5), (c, 6)), added=6) == a


def test_nothing_pushed_since_the_workflow_was_added(repo):
    _, (a, b, c) = repo
    assert start(repo, [run(c)], pushed((a, 1), (c, 2))) is None


@pytest.mark.parametrize('history', ['created since', 'no records'])
def test_reviewed_whole_when_there_is_no_earlier_state(repo, history):
    _, (a, b, c) = repo
    assert start(repo, [run(c)], pushed((c, 7)) if history == 'created since' else []) == nightly.EMPTY_TREE


def test_rewritten_history_starts_where_it_diverged(repo, compare):
    _, (a, b, c) = repo
    compare(0, f'{a}\n')
    assert start(repo, [run(c), run(GONE, 'success', 6)]) == a


def test_rewritten_history_is_reviewed_whole_if_the_old_commit_is_gone(repo, compare):
    _, (a, b, c) = repo
    compare(1, err='gh: Not Found (HTTP 404)')
    assert start(repo, [run(c), run(GONE, 'success', 6)]) == nightly.EMPTY_TREE


def test_api_failure_is_an_error_not_a_skip(repo, compare):
    _, (a, b, c) = repo
    compare(1, err='gh: Server Error (HTTP 502)')
    with pytest.raises(RuntimeError):
        start(repo, [run(c), run(GONE, 'success', 6)])


def test_successes_of_other_events_do_not_count(repo):
    _, (a, b, c) = repo
    assert start(repo, [run(c), run(c, 'success', 6, 'push')], pushed((a, 1), (b, 5), (c, 6))) == b
