#!/usr/bin/env python3
"""Add the GLM security review to every repository you own, and keep adding it to new ones.

Shows what it would do unless --apply is given. Needs the gh CLI logged in with the repo and workflow
scopes. The Z.ai key is read from ZAI_API_KEY, or from ~/.config/glm-security/env.

Each repository gets a ZAI_API_KEY secret and .github/workflows/security-review.yml on its default
branch. Public ones review each pull request and push. Private ones, which pay for Actions minutes,
review once a night. Forks and archived repositories are left alone, as are names listed in
~/.config/glm-security/exclude. A repository is set up only once, so removing the workflow or turning
Actions off later is respected. For the same reason, one with Actions turned off is skipped unless
--enable-actions is given. That also disables every other workflow in it, and records them in the
state file so they can be enabled again.
"""

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

CONFIG = Path.home() / '.config/glm-security'
STATE = Path.home() / '.local/state/glm-security/enrolled.json'
WORKFLOW = '.github/workflows/security-review.yml'
ACTION_REPO = 'faratech/glm-security-review'
EXAMPLES = Path(__file__).resolve().parent.parent / 'examples'
TEMPLATES = {'PUBLIC': EXAMPLES / 'security-review.yml', 'PRIVATE': EXAMPLES / 'nightly-security-review.yml'}


class GhError(RuntimeError):
    """A gh call failed."""


def gh(*args, stdin=None):
    done = subprocess.run(['gh', *args], input=stdin, capture_output=True, text=True, timeout=120)
    if done.returncode:
        raise GhError((done.stderr.strip() or done.stdout.strip())[:300])
    return done.stdout


def gh_json(*args, stdin=None):
    out = gh(*args, stdin=stdin)
    return json.loads(out) if out.strip() else None


def read_key():
    key = os.environ.get('ZAI_API_KEY', '').strip()
    if not key and (CONFIG / 'env').exists():
        for line in (CONFIG / 'env').read_text().splitlines():
            if line.startswith('ZAI_API_KEY='):
                key = line.split('=', 1)[1].strip().strip('\'"')
    if not key:
        raise SystemExit(f'No Z.ai key in ZAI_API_KEY or {CONFIG / "env"}')
    return key


def read_names(path):
    lines = path.read_text().splitlines() if path.exists() else []
    return {line.strip() for line in lines if line.strip() and not line.startswith('#')}


def skip_reason(repo, enrolled, excluded):
    """Why a repository from `gh repo list` needs no setup, or None."""
    if repo['id'] in enrolled and not enrolled[repo['id']].get('unfinished'):
        return 'already set up'
    if repo['name'] in excluded:
        return 'excluded'
    if f"{repo['owner']['login']}/{repo['name']}" == ACTION_REPO:
        return 'reviews itself'
    for field, reason in (('isArchived', 'archived'), ('isFork', 'fork'), ('isEmpty', 'empty')):
        if repo[field]:
            return reason
    return None


def render_workflow(visibility, name, branch, sha):
    """The example workflow for one repository, pinned to a version of the action."""
    text = TEMPLATES[visibility].read_text().split('\n', 1)[1]  # the first line is for people copying by hand
    if visibility == 'PUBLIC':
        when = ('branches: [main]', f'branches: [{json.dumps(branch)}]')
    else:  # spread over the hour after midnight, because the repositories share one rate-limited key
        when = ("cron: '0 0 * * *'", f"cron: '{int(hashlib.sha256(name.encode()).hexdigest(), 16) % 60} 0 * * *'")
    for old, new in (when, ('REPLACE_WITH_COMMIT_SHA', sha)):
        if text.count(old) != 1:
            raise ValueError(f'The example workflow should contain {old!r} exactly once')
        text = text.replace(old, new)
    return text


def save_state(enrolled):
    STATE.parent.mkdir(parents=True, exist_ok=True)
    partial = STATE.with_suffix('.tmp')
    partial.write_text(json.dumps(enrolled, indent=1, sort_keys=True))
    partial.replace(STATE)


def disable_other_workflows(slug, disabled, save):
    """Turn off every workflow but ours.

    Each path is added to `disabled` and saved first. Once it's off, a retry can't tell that we did it.
    """
    for flow in gh_json('api', f'repos/{slug}/actions/workflows?per_page=100')['workflows']:
        # GitHub's own dynamic workflows, such as Dependabot's, have no file and run regardless
        if flow['state'] == 'active' and flow['path'] != WORKFLOW and flow['path'].startswith('.github/'):
            if flow['path'] not in disabled:
                disabled.append(flow['path'])
                save()
            gh('api', '-X', 'PUT', f"repos/{slug}/actions/workflows/{flow['id']}/disable")


def set_up(slug, branch, workflow, key, author, enable_actions, disabled, save):
    if not gh_json('api', f'repos/{slug}/actions/permissions')['enabled']:
        if not enable_actions:
            return None
    elif not disabled:  # otherwise an earlier attempt stopped partway, so finish it
        enable_actions = False
    gh('secret', 'set', 'ZAI_API_KEY', '--repo', slug, stdin=key)
    try:
        gh('api', f'repos/{slug}/contents/{WORKFLOW}?ref={branch}')
        result = 'kept the existing workflow'
    except GhError as error:
        if 'HTTP 404' not in str(error):
            raise
        body = {
            # [skip ci] stops this commit from setting off builds and deployments
            'message': 'Add GLM security review [skip ci]',
            'content': base64.b64encode(workflow.encode()).decode(),
            'branch': branch, 'author': author, 'committer': author,
        }
        gh('api', '-X', 'PUT', f'repos/{slug}/contents/{WORKFLOW}', '--input', '-', stdin=json.dumps(body))
        result = 'added'
    if enable_actions:  # last, so nothing runs before the setup is complete
        disable_other_workflows(slug, disabled, save)
        gh('api', '-X', 'PUT', f'repos/{slug}/actions/permissions', '-F', 'enabled=true')
        result += f', Actions turned on, {len(disabled)} other workflow(s) disabled'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--apply', action='store_true', help='make the changes')
    parser.add_argument('--enable-actions', action='store_true', help='turn Actions on where it is off, for this review only')
    parser.add_argument('--only', nargs='+', metavar='NAME', help='limit to these repositories')
    parser.add_argument('--public-only', action='store_true', help='leave private repositories alone')
    parser.add_argument('--sha', help=f'version of the action to pin (default: latest {ACTION_REPO} main)')
    args = parser.parse_args()

    user = gh_json('api', 'user')
    author = {'name': user['login'], 'email': f"{user['id']}+{user['login']}@users.noreply.github.com"}
    repos = gh_json('repo', 'list', user['login'], '--limit', '1000', '--json',
                    'id,name,owner,visibility,isFork,isArchived,isEmpty,defaultBranchRef')
    enrolled = json.loads(STATE.read_text()) if STATE.exists() else {}
    excluded = read_names(CONFIG / 'exclude')
    todo = [r for r in repos if (not args.only or r['name'] in args.only)
            and (not args.public_only or r['visibility'] == 'PUBLIC')
            and not skip_reason(r, enrolled, excluded)]
    if not todo:
        return 0

    key = read_key()
    sha = args.sha or gh_json('api', f'repos/{ACTION_REPO}/commits/main')['sha']
    failed = False
    for repo in todo:
        name, branch = repo['name'], repo['defaultBranchRef']['name']
        if not args.apply:
            print(f'{name}: would be set up on {branch}')
            continue
        # Carries over what an earlier, unfinished attempt disabled
        disabled = list(enrolled.get(repo['id'], {}).get('disabled_workflows', []))

        def save(**extra):
            enrolled[repo['id']] = {'name': name, 'disabled_workflows': disabled, **extra}
            save_state(enrolled)

        try:
            workflow = render_workflow(repo['visibility'], name, branch, sha)
            result = set_up(f"{user['login']}/{name}", branch, workflow, key, author,
                            args.enable_actions, disabled, lambda: save(unfinished=True))
        except (GhError, subprocess.TimeoutExpired) as error:
            failed = True
            result = f'FAILED: {error}'
            if disabled:
                result += f'\n  disabled so far: {", ".join(disabled)}'
        else:
            if result is None:
                continue  # Actions is off. Say nothing, since scheduled runs would repeat it every time.
            save()
        print(f'{name}: {result}', flush=True)
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
