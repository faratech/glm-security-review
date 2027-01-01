"""Builds review input from local git, for pushes and for PRs too large for the GitHub diff API."""

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List

from claudecode.logger import get_logger

logger = get_logger(__name__)

EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904'
ZERO_SHA = '0' * 40
MAX_COMMIT_LOOKUPS = 100


class ChangeSourceError(ValueError):
    """Raised when the pushed change can't be determined reliably."""


@dataclass
class PushChange:
    data: Dict[str, Any]
    diff: str
    commits: List[str]
    notes: List[str] = field(default_factory=list)


def _git(repo_dir: Path, *args: str) -> str:
    result = subprocess.run(
        ['git', '-c', 'core.quotepath=off', *args], cwd=repo_dir, capture_output=True,
        text=True, encoding='utf-8', errors='replace', timeout=120)
    if result.returncode != 0:
        raise ChangeSourceError(f'git {args[0]} failed: {result.stderr.strip()[:300]}')
    return result.stdout


def _exists(repo_dir: Path, rev: str) -> bool:
    try:
        _git(repo_dir, 'cat-file', '-e', f'{rev}^{{commit}}')
        return True
    except ChangeSourceError:
        return False


def _check_sha(value: str) -> str:
    if not re.fullmatch(r'[0-9a-f]{40,64}', value or ''):
        raise ChangeSourceError(f'Not a commit SHA: {value!r}')
    return value


def _diff(repo_dir: Path, start: str, end: str, *options: str) -> str:
    # Attributes come from an empty tree: a pushed .gitattributes could otherwise mark code as binary
    return _git(repo_dir, f'--attr-source={EMPTY_TREE}', 'diff', '--no-ext-diff', '--no-textconv', '--no-color', *options, start, end, '--')


def local_diff(repo_dir: Path, base: str, head: str) -> str:
    """Diff from the merge base, matching what GitHub shows for a pull request."""
    base, head = _check_sha(base), _check_sha(head)
    return _diff(repo_dir, _git(repo_dir, 'merge-base', base, head).strip(), head)


def load_push_change(repo_dir: Path, before: str, after: str, repo_name: str, user: str) -> PushChange:
    """Describe the commits a push added, in the shape get_pr_data returns."""
    before, after = _check_sha(before), _check_sha(after)
    if _git(repo_dir, 'rev-parse', '--is-shallow-repository').strip() == 'true':
        raise ChangeSourceError('Reviewing a push needs full history. Set fetch-depth: 0 on actions/checkout.')

    notes: List[str] = []
    if before == EMPTY_TREE:  # a scheduled review of a repository less than a day old
        start = EMPTY_TREE
        commits = _git(repo_dir, 'rev-list', after).split()
    elif before != ZERO_SHA and _exists(repo_dir, before):
        start = _git(repo_dir, 'merge-base', before, after).strip()
        commits = _git(repo_dir, 'rev-list', f'{before}..{after}').split()
    else:
        notes.append('The previous commit of this branch is unavailable (new branch or force-push), '
                     'so only the head commit was reviewed.')
        start = f'{after}^' if _exists(repo_dir, f'{after}^') else EMPTY_TREE
        commits = [after]

    files = []
    numstat = _diff(repo_dir, start, after, '--numstat', '--no-renames', '-z')
    for entry in filter(None, numstat.split('\0')):
        added, deleted, name = entry.split('\t', 2)
        files.append({'filename': name, 'additions': int(added) if added.isdigit() else 0,
                      'deletions': int(deleted) if deleted.isdigit() else 0})

    data = {
        'number': None,
        'range': f'{start[:12] if start != EMPTY_TREE else "(start)"}..{after[:12]}',
        'title': _git(repo_dir, 'log', '-1', '--format=%s', after).strip(),
        'body': '',
        'user': user,
        'head': {'sha': after, 'repo': {'full_name': repo_name}},
        'files': files,
        'additions': sum(f['additions'] for f in files),
        'deletions': sum(f['deletions'] for f in files),
        'changed_files': len(files),
    }
    return PushChange(data, _diff(repo_dir, start, after), commits, notes)


def already_reviewed_in_prs(client, repo_name: str, commits: List[str], branch: str) -> bool:
    """True only if every commit came from a merged PR whose review finished successfully.

    Any doubt returns False: reviewing twice is cheaper than never reviewing.
    """
    if not commits or len(commits) > MAX_COMMIT_LOOKUPS:
        return False

    def was_reviewed(pull: Dict[str, Any]) -> bool:
        head_repo = pull['head'].get('repo') or {}
        return bool(pull.get('merged_at') and pull['base']['ref'] == branch
                    and head_repo.get('full_name') == repo_name
                    and pull['user']['login'] != 'dependabot[bot]'
                    and client.review_succeeded(repo_name, pull['head']['sha']))

    try:
        return all(any(was_reviewed(p) for p in client.get_commit_pulls(repo_name, sha)) for sha in commits)
    except Exception as e:
        logger.warning(f'Could not look up pull requests for pushed commits: {e}')
        return False
