#!/usr/bin/env python3
"""Print the commit a scheduled review should start from, or nothing if there is nothing new.

That is the commit checked by the last successful scheduled run, so a failed night is covered by the
next one. Before the first success, it is the branch as it stood a day before the workflow was added.
When that can't be established the whole branch is reviewed, because a skipped night counts as a success
and whatever it missed would never be looked at again.
"""

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta
from urllib.parse import quote

EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904'
EVENTS = ('schedule', 'workflow_dispatch')


def gh_api(path, *args):
    return subprocess.run(['gh', 'api', path, *args], capture_output=True, text=True, timeout=120)


def checked(done):
    if done.returncode:
        raise RuntimeError(f'{done.args[0]} failed: {done.stderr.strip()[:300]}')
    return done.stdout


def parse_time(text):
    return datetime.fromisoformat(text.replace('Z', '+00:00'))


def tip_at(when, pushes):
    """The branch's commit at a time, or None if unknown. `pushes` are newest first.

    Goes by when GitHub received each push, because commit dates are set by whoever makes the commit.
    """
    later = [p for p in pushes if parse_time(p['timestamp']) > when]
    if later:
        before = later[-1]['before']
        return before if before.strip('0') else None  # all zeros: the branch was created after that time
    return pushes[0]['after'] if pushes else None


def merge_base(repo_dir, repo, old, head):
    """The newest commit shared by both, or None if there is none or `old` no longer exists."""
    found = subprocess.run(['git', 'merge-base', old, head], cwd=repo_dir, capture_output=True, text=True, timeout=120)
    if found.returncode == 0:
        return found.stdout.strip()
    if found.returncode == 1:
        return None
    # A force push left `old` out of the checkout, but GitHub usually still has it. Page 2 has no file diffs.
    found = gh_api(f'repos/{repo}/compare/{old}...{head}?per_page=1&page=2', '--jq', '.merge_base_commit.sha')
    if found.returncode and 'HTTP 404' in found.stderr:
        return None
    return checked(found).strip()


def find_start(head, runs, added, get_pushes, get_merge_base):
    """`runs` are this workflow's runs on the branch, newest first. `added` is when it was created."""
    runs = [r for r in runs if r['event'] in EVENTS]
    old = next((r['head_sha'] for r in runs if r['conclusion'] == 'success'), None)
    if old is None:
        # Not just the oldest run, because GitHub can drop a scheduled run without a trace
        first = min(parse_time(t) for t in [added, *(r['created_at'] for r in runs)])
        old = tip_at(first - timedelta(days=1), get_pushes())
    if old == head:
        return None
    start = (get_merge_base(old, head) if old else None) or EMPTY_TREE
    return None if start == head else start


def main():
    repo, branch, head = os.environ['GITHUB_REPOSITORY'], os.environ['GITHUB_REF_NAME'], os.environ['GITHUB_SHA']
    # owner/repo/.github/workflows/file.yml@refs/heads/main
    workflow = quote(os.environ['GITHUB_WORKFLOW_REF'].split('@')[0].rsplit('/', 1)[1])
    api = f'repos/{repo}/actions/workflows/{workflow}'
    added = json.loads(checked(gh_api(api)))['created_at']
    runs = json.loads(checked(gh_api(f'{api}/runs?branch={quote(branch, safe="")}&per_page=100')))['workflow_runs']

    def get_pushes():
        lines = checked(gh_api(f'repos/{repo}/activity?ref={quote(f"refs/heads/{branch}", safe="")}&per_page=100',
                               '--paginate', '--jq', '.[] | {timestamp, before, after} | tojson'))
        return [json.loads(line) for line in lines.splitlines()]

    def get_merge_base(old, new):
        return merge_base(os.environ['GITHUB_WORKSPACE'], repo, old, new)

    print(find_start(head, runs, added, get_pushes, get_merge_base) or '')


if __name__ == '__main__':
    sys.exit(main())
