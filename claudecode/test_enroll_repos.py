"""Tests for scripts/enroll_repos.py, with the gh CLI faked."""

import importlib.util
import json
import re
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
    assert enroll.skip_reason(repo(), {'id-app': {'name': 'app'}}, set())
    assert enroll.skip_reason(repo(), {}, {'app'})


def test_workflow_is_pinned_and_uses_the_default_branch():
    text = enroll.render_workflow('PUBLIC', 'app', 'rust-port', SHA)
    assert '    branches: ["rust-port"]\n' in text
    assert f'uses: {enroll.ACTION_REPO}@{SHA}\n' in text
    assert 'Copy to' not in text


def test_private_repos_review_nightly_only():
    text = enroll.render_workflow('PRIVATE', 'app', 'main', SHA)
    assert re.search(r"cron: '[0-5]?\d 0 \* \* \*'\n      timezone: America/New_York\n", text)
    assert f'uses: {enroll.ACTION_REPO}@{SHA}\n' in text
    assert 'pull_request:' not in text and 'push:' not in text


class FakeGh:
    def __init__(self, actions_on=True, has_workflow=False):
        self.actions_on, self.has_workflow, self.calls = actions_on, has_workflow, []

    def __call__(self, *args, stdin=None):
        self.calls.append((args, stdin))
        if args[-1].endswith('/actions/permissions'):
            return json.dumps({'enabled': self.actions_on})
        if '/actions/workflows?' in args[-1]:
            paths = ('.github/workflows/deploy.yml', enroll.WORKFLOW, 'dynamic/dependabot/update')
            return json.dumps({'workflows': [{'id': i, 'state': 'active', 'path': p} for i, p in enumerate(paths)]})
        if 'PUT' not in args and '/contents/' in args[1] and not self.has_workflow:
            raise enroll.GhError('gh: Not Found (HTTP 404)')
        return '{}'

    def writes(self):
        return [a for a, _ in self.calls if 'PUT' in a or a[0] == 'secret']


def set_up(monkeypatch, fake, enable=False):
    monkeypatch.setattr(enroll, 'gh', fake)
    disabled = []
    return enroll.set_up('me/app', 'main', 'wf', 'the-key', {'name': 'me', 'email': 'e'}, enable, disabled, lambda: None), disabled


def test_actions_off_changes_nothing_unless_asked(monkeypatch):
    fake = FakeGh(actions_on=False)
    assert set_up(monkeypatch, fake)[0] is None
    assert fake.writes() == []


def test_other_workflows_are_disabled_before_actions_is_turned_on(monkeypatch):
    fake = FakeGh(actions_on=False)
    _, disabled = set_up(monkeypatch, fake, enable=True)
    assert disabled == ['.github/workflows/deploy.yml']
    assert [w[0] for w in fake.writes()] == ['secret', 'api', 'api', 'api']
    assert fake.writes()[-2][-1].endswith('/workflows/0/disable')
    assert 'enabled=true' in fake.writes()[-1]
    assert not any('allowed_actions' in part for part in fake.writes()[-1])


def test_key_is_passed_on_stdin_and_commit_skips_ci(monkeypatch):
    fake = FakeGh()
    assert set_up(monkeypatch, fake) == ('added', [])
    assert not any('the-key' in part for args, _ in fake.calls for part in args)
    assert '[skip ci]' in json.loads(fake.calls[-1][1])['message']


def test_existing_workflow_is_not_overwritten(monkeypatch):
    fake = FakeGh(has_workflow=True)
    assert 'kept' in set_up(monkeypatch, fake)[0]
    assert [w[0] for w in fake.writes()] == ['secret']


@pytest.mark.parametrize('turned_on_meanwhile', [False, True])
@pytest.mark.parametrize('fails_at', ['/workflows/2/disable', 'enabled=true'])
def test_interrupted_setup_is_finished_by_the_retry(monkeypatch, tmp_path, fails_at, turned_on_meanwhile):
    """The retry sees them as already off, so only the state file knows they were ours."""
    flows = {1: 'active', 2: 'active', 3: 'disabled_manually'}
    failures = [fails_at]

    def gh(*args, stdin=None):
        if failures and args[-1].endswith(failures[0]):
            failures.clear()
            raise enroll.GhError('HTTP 502')
        if args[:2] == ('api', 'user'):
            return json.dumps({'login': 'me', 'id': 1})
        if args[0] == 'repo':
            return json.dumps([repo(visibility='PRIVATE', defaultBranchRef={'name': 'main'})])
        if args[-1].endswith('/actions/permissions'):
            return json.dumps({'enabled': turned_on_meanwhile and not failures})
        if args[-1].endswith('/disable'):
            flows[int(args[-1].split('/')[-2])] = 'disabled_manually'
        if '/actions/workflows?' in args[-1]:
            return json.dumps({'workflows': [{'id': i, 'state': s, 'path': f'.github/workflows/{i}.yml'} for i, s in flows.items()]})
        return '{}'

    monkeypatch.setattr(enroll, 'gh', gh)
    monkeypatch.setattr(enroll, 'STATE', tmp_path / 'state/enrolled.json')
    monkeypatch.setattr(enroll, 'CONFIG', tmp_path)
    monkeypatch.setenv('ZAI_API_KEY', 'k')
    monkeypatch.setattr('sys.argv', ['enroll', '--apply', '--enable-actions', '--sha', SHA])
    assert enroll.main() == 1
    assert json.loads(enroll.STATE.read_text())['id-app']['unfinished']
    assert enroll.main() == 0
    assert json.loads(enroll.STATE.read_text())['id-app'] == {
        'name': 'app', 'disabled_workflows': ['.github/workflows/1.yml', '.github/workflows/2.yml']}
    assert set(flows.values()) == {'disabled_manually'}
