"""Tests for scripts/enroll_repos.py, with the gh CLI faked."""

import importlib.util
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / 'scripts/enroll_repos.py'
spec = importlib.util.spec_from_file_location('enroll_repos', SCRIPT)
enroll = importlib.util.module_from_spec(spec)
spec.loader.exec_module(enroll)

SHA = 'a' * 40


def repo(name='app', **extra):
    return {'id': f'id-{name}', 'name': name, 'owner': {'login': 'me'}, 'isFork': False, 'isArchived': False, 'isEmpty': False, **extra}


@pytest.mark.parametrize('extra,reason', [
    ({}, None), ({'isFork': True}, 'fork'), ({'isArchived': True}, 'archived'), ({'isEmpty': True}, 'empty'),
])
def test_which_repos_are_set_up(extra, reason):
    assert enroll.skip_reason(repo(**extra), {}, set()) == reason


def test_done_and_excluded_repos_are_left_alone():
    assert enroll.skip_reason(repo(), {'id-app': 'app'}, set())
    assert enroll.skip_reason(repo(), {}, {'app'})


def test_workflow_is_pinned_and_uses_the_default_branch():
    text = enroll.render_workflow(enroll.TEMPLATE.read_text(), 'rust-port', SHA)
    assert '    branches: ["rust-port"]\n' in text
    assert f'uses: {enroll.ACTION_REPO}@{SHA}\n' in text
    assert 'Copy to' not in text


class FakeGh:
    def __init__(self, actions_on=True, has_workflow=False):
        self.actions_on, self.has_workflow, self.calls = actions_on, has_workflow, []

    def __call__(self, *args, stdin=None):
        self.calls.append((args, stdin))
        if args[-1].endswith('/actions/permissions'):
            return json.dumps({'enabled': self.actions_on})
        if 'PUT' not in args and '/contents/' in args[1] and not self.has_workflow:
            raise enroll.GhError('gh: Not Found (HTTP 404)')
        return '{}'

    def writes(self):
        return [a for a, _ in self.calls if 'PUT' in a or a[0] == 'secret']


def set_up(monkeypatch, fake, enable=False):
    monkeypatch.setattr(enroll, 'gh', fake)
    return enroll.set_up('me/app', 'main', 'wf', 'the-key', {'name': 'me', 'email': 'e'}, enable)


def test_actions_off_changes_nothing_unless_asked(monkeypatch):
    fake = FakeGh(actions_on=False)
    assert set_up(monkeypatch, fake) is None
    assert fake.writes() == []


def test_actions_is_turned_on_last(monkeypatch):
    fake = FakeGh(actions_on=False)
    set_up(monkeypatch, fake, enable=True)
    assert [w[0] for w in fake.writes()] == ['secret', 'api', 'api']
    assert 'enabled=true' in fake.writes()[-1]
    assert not any('allowed_actions' in part for part in fake.writes()[-1])


def test_key_is_passed_on_stdin_and_commit_skips_ci(monkeypatch):
    fake = FakeGh()
    assert set_up(monkeypatch, fake) == 'added'
    assert not any('the-key' in part for args, _ in fake.calls for part in args)
    assert '[skip ci]' in json.loads(fake.calls[-1][1])['message']


def test_existing_workflow_is_not_overwritten(monkeypatch):
    fake = FakeGh(has_workflow=True)
    assert 'kept' in set_up(monkeypatch, fake)
    assert [w[0] for w in fake.writes()] == ['secret']
