#!/usr/bin/env python3
"""Print the commit a scheduled review should start from, or nothing if there is nothing new.

That is the commit checked by the last successful scheduled run, so a failed night is covered by the
next one. Before the first success, it is the last commit made more than a day before the first run.
"""

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta
from urllib.parse import quote

EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904'
EVENTS = ('schedule', 'workflow_dispatch')


def git(repo_dir, *args):
    return subprocess.run(['git', *args], cwd=repo_dir, capture_output=True, text=True, timeout=120)


def find_start(repo_dir, head, runs):
    """`runs` are this workflow's runs on the branch, newest first, including the current one."""
    runs = [r for r in runs if r['event'] in EVENTS]
    for run in runs:
        if run['conclusion'] == 'success':
            if run['head_sha'] == head:
                return None
            if git(repo_dir, 'merge-base', '--is-ancestor', run['head_sha'], head).returncode == 0:
                return run['head_sha']
            break  # history was rewritten, so go by date from that run instead
    else:
        run = runs[-1]
    since = datetime.fromisoformat(run['created_at'].replace('Z', '+00:00')) - timedelta(days=1)
    found = git(repo_dir, 'rev-list', '-1', f'--before={since.isoformat()}', head)
    if found.returncode:
        raise RuntimeError(f'git rev-list failed: {found.stderr.strip()[:300]}')
    start = found.stdout.strip() or EMPTY_TREE
    return None if start == head else start


def main():
    repo, branch = os.environ['GITHUB_REPOSITORY'], os.environ['GITHUB_REF_NAME']
    # owner/repo/.github/workflows/file.yml@refs/heads/main
    workflow = os.environ['GITHUB_WORKFLOW_REF'].split('@')[0].rsplit('/', 1)[1]
    runs = json.loads(subprocess.run(
        ['gh', 'api', f'repos/{repo}/actions/workflows/{quote(workflow)}/runs?branch={quote(branch, safe="")}&per_page=100'],
        capture_output=True, text=True, timeout=60, check=True).stdout)['workflow_runs']
    print(find_start(os.environ['GITHUB_WORKSPACE'], os.environ['GITHUB_SHA'], runs) or '')


if __name__ == '__main__':
    sys.exit(main())
