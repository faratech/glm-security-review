"""Tests for scripts/nightly_range.py against a real git repository."""

import importlib.util
import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / 'scripts/nightly_range.py'
spec = importlib.util.spec_from_file_location('nightly_range', SCRIPT)
nightly = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nightly)


@pytest.fixture
def repo(tmp_path):
    """Commits made on 1, 5 and 6 January."""
    def git(*args, date='2027-01-01T12:00:00Z'):
        env = {**os.environ, 'GIT_AUTHOR_DATE': date, 'GIT_COMMITTER_DATE': date, 'GIT_CONFIG_GLOBAL': '/dev/null'}
        return subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@t', *args], cwd=tmp_path, env=env,
                              check=True, capture_output=True, text=True).stdout.strip()
    git('init', '-q')
    shas = []
    for day in (1, 5, 6):
        git('commit', '-q', '--allow-empty', '-m', f'd{day}', date=f'2027-01-0{day}T12:00:00Z')
        shas.append(git('rev-parse', 'HEAD'))
    return tmp_path, shas


def run(sha, conclusion=None, day=7, event='schedule'):
    return {'event': event, 'conclusion': conclusion, 'head_sha': sha, 'created_at': f'2027-01-0{day}T05:00:00Z'}


def test_starts_from_the_last_success_even_after_failed_nights(repo):
    path, (a, b, c) = repo
    runs = [run(c), run(b, 'failure', 6), run(a, 'success', 5)]
    assert nightly.find_start(path, c, runs) == a


def test_nothing_new(repo):
    path, (a, b, c) = repo
    assert nightly.find_start(path, c, [run(c), run(c, 'success', 6)]) is None


def test_first_run_covers_the_last_day(repo):
    path, (a, b, c) = repo
    assert nightly.find_start(path, c, [run(c)]) == b


def test_failed_first_run_is_not_forgotten(repo):
    path, (a, b, c) = repo
    assert nightly.find_start(path, c, [run(c, day=7), run(b, 'failure', 6)]) == a


def test_brand_new_repository_is_reviewed_whole(repo):
    path, (a, b, c) = repo
    assert nightly.find_start(path, c, [run(c, day=2)]) == nightly.EMPTY_TREE


def test_rewritten_history_falls_back_to_the_date(repo):
    path, (a, b, c) = repo
    assert nightly.find_start(path, c, [run(c), run('f' * 40, 'success', 6)]) == a


def test_successes_of_other_events_do_not_count(repo):
    path, (a, b, c) = repo
    assert nightly.find_start(path, c, [run(c), run(c, 'success', 6, 'pull_request')]) == b
