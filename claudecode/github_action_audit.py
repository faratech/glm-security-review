#!/usr/bin/env python3
"""
Simplified PR Security Audit for GitHub Actions
Runs Claude Code security audit on current working directory and outputs findings to stdout
"""

import os
import sys
import json
import subprocess
import tempfile
import requests
from typing import Dict, Any, List, Tuple, Optional
from pathlib import Path
from urllib.parse import quote
import random
import re
import time

# Import existing components we can reuse
from claudecode.prompts import get_security_audit_prompt
from claudecode.findings_filter import FindingsFilter
from claudecode.findings_output import annotate_findings, meets_threshold, redact_secrets, render_summary, resolve_in_repo
from claudecode.change_source import ChangeSourceError, already_reviewed_in_prs, load_push_change, local_diff
from claudecode.constants import (
    API_KEY_ENV,
    DEFAULT_BASE_URL,
    EXIT_CONFIGURATION_ERROR,
    EXIT_FINDINGS,
    DEFAULT_CLAUDE_MODEL,
    EXIT_SUCCESS,
    EXIT_GENERAL_ERROR,
    MAX_DIFF_CHARS,
    SUBPROCESS_TIMEOUT,
    cli_model_name,
)
from claudecode.logger import get_logger

logger = get_logger(__name__)

# The Z.ai errors that clear by themselves. Its other 429s mean an empty balance or a plan limit.
RATE_LIMITED = re.compile(r'API Error: (529|429\b.*(\b1302\b|\b1305\b|rate limit reached))', re.IGNORECASE | re.DOTALL)

class ConfigurationError(ValueError):
    """Raised when configuration is invalid or missing."""
    pass

class AuditError(ValueError):
    """Raised when security audit operations fail."""
    pass

class GitHubActionClient:
    """Simplified GitHub API client for GitHub Actions environment."""
    
    def __init__(self):
        """Initialize GitHub client using environment variables."""
        self.github_token = os.environ.get('GITHUB_TOKEN')
        if not self.github_token:
            raise ValueError("GITHUB_TOKEN environment variable required")
            
        self.headers = {
            'Authorization': f'Bearer {self.github_token}',
            'Accept': 'application/vnd.github.v3+json',
            'X-GitHub-Api-Version': '2022-11-28'
        }
        
        # Get excluded directories from environment
        exclude_dirs = os.environ.get('EXCLUDE_DIRECTORIES', '')
        self.excluded_dirs = [d.strip() for d in exclude_dirs.split(',') if d.strip()] if exclude_dirs else []
        if self.excluded_dirs:
            print(f"[Debug] Excluded directories: {self.excluded_dirs}", file=sys.stderr)
        
        # Changed files whose diff was left out for carrying a generated-code marker
        self.omitted_files: List[str] = []
    
    def _get(self, path: str, accept: Optional[str] = None, **params):
        headers = {**self.headers, 'Accept': accept} if accept else self.headers
        response = requests.get(f"https://api.github.com/repos/{path}", headers=headers, params=params, timeout=30)
        response.raise_for_status()
        return response
    
    def get_commit_pulls(self, repo_name: str, sha: str) -> List[Dict[str, Any]]:
        """List pull requests associated with a commit."""
        return self._get(f"{repo_name}/commits/{sha}/pulls").json()
    
    def review_succeeded(self, repo_name: str, head_sha: str) -> bool:
        """Whether this workflow completed successfully on a pull request's final commit."""
        # GITHUB_WORKFLOW_REF looks like owner/repo/.github/workflows/file.yml@refs/heads/main
        workflow = os.environ.get('GITHUB_WORKFLOW_REF', '').split('@')[0].removeprefix(f'{repo_name}/')
        if not workflow:
            return False
        runs = self._get(f"{repo_name}/actions/runs", head_sha=head_sha, event='pull_request', per_page=100).json()
        return any(r.get('path', '').split('@')[0] == workflow and r.get('conclusion') == 'success'
                   for r in runs['workflow_runs'])
    
    def get_merge_base(self, repo_name: str, base: str, head: str) -> str:
        """Merge base according to GitHub, which works even if the base commit isn't checked out."""
        return self._get(f"{repo_name}/compare/{base}...{head}", per_page=1).json()['merge_base_commit']['sha']
    
    def get_file(self, repo_name: str, path: str, ref: str) -> str:
        """Read a file as of a given commit."""
        return self._get(f"{repo_name}/contents/{quote(path)}", 'application/vnd.github.raw+json', ref=ref).text
    
    def get_pr_data(self, repo_name: str, pr_number: int) -> Dict[str, Any]:
        """Get PR metadata and files from GitHub API.
        
        Args:
            repo_name: Repository name in format "owner/repo"
            pr_number: Pull request number
            
        Returns:
            Dictionary containing PR data
        """
        # Get PR metadata
        pr_url = f"https://api.github.com/repos/{repo_name}/pulls/{pr_number}"
        response = requests.get(pr_url, headers=self.headers)
        response.raise_for_status()
        pr_data = response.json()
        
        # Get PR files with pagination support
        files_url = f"https://api.github.com/repos/{repo_name}/pulls/{pr_number}/files?per_page=100"
        files_data: List[Dict[str, Any]] = []
        page = 1
        while True:
            response = requests.get(files_url if page == 1 else f"{files_url}&page={page}", headers=self.headers)
            response.raise_for_status()
            batch = response.json()
            files_data.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        
        return {
            'number': pr_data['number'],
            'title': pr_data['title'],
            'body': pr_data.get('body', ''),
            'user': pr_data['user']['login'],
            'created_at': pr_data['created_at'],
            'updated_at': pr_data['updated_at'],
            'state': pr_data['state'],
            'head': {
                'ref': pr_data['head']['ref'],
                'sha': pr_data['head']['sha'],
                'repo': {
                    'full_name': pr_data['head']['repo']['full_name'] if pr_data['head']['repo'] else repo_name
                }
            },
            'base': {
                'ref': pr_data['base']['ref'],
                'sha': pr_data['base']['sha']
            },
            'files': [
                {
                    'filename': f['filename'],
                    'status': f['status'],
                    'additions': f['additions'],
                    'deletions': f['deletions'],
                    'changes': f['changes'],
                    'patch': f.get('patch', '')
                }
                for f in files_data
                if not self._is_excluded(f['filename'])
            ],
            'additions': pr_data['additions'],
            'deletions': pr_data['deletions'],
            'changed_files': pr_data['changed_files']
        }
    
    def get_pr_diff(self, repo_name: str, pr_number: int) -> str:
        """Get complete PR diff in unified format.
        
        Args:
            repo_name: Repository name in format "owner/repo"
            pr_number: Pull request number
            
        Returns:
            Complete PR diff in unified format
        """
        url = f"https://api.github.com/repos/{repo_name}/pulls/{pr_number}"
        headers = dict(self.headers)
        headers['Accept'] = 'application/vnd.github.diff'
        
        response = requests.get(url, headers=headers)
        response.raise_for_status()
        
        return self._filter_generated_files(response.text)
    
    def _is_excluded(self, filepath: str) -> bool:
        """Check if a file should be excluded based on directory patterns."""
        for excluded_dir in self.excluded_dirs:
            # Normalize excluded directory (remove leading ./ if present)
            if excluded_dir.startswith('./'):
                normalized_excluded = excluded_dir[2:]
            else:
                normalized_excluded = excluded_dir
            
            # Check if file starts with excluded directory
            if filepath.startswith(excluded_dir + '/'):
                return True
            if filepath.startswith(normalized_excluded + '/'):
                return True
            
            # Check if excluded directory appears anywhere in the path
            if '/' + normalized_excluded + '/' in filepath:
                return True
            
        return False
    
    def _filter_generated_files(self, diff_text: str) -> str:
        """Filter out generated files and excluded directories from diff content."""
        
        file_sections = re.split(r'(?=^diff --git)', diff_text, flags=re.MULTILINE)
        filtered_sections = []
        
        for section in file_sections:
            if not section.strip():
                continue
                
            # Skip generated files
            if ('@generated by' in section or 
                '@generated' in section or 
                'Code generated by OpenAPI Generator' in section or
                'Code generated by protoc-gen-go' in section):
                # Anyone can type this marker, so the omission has to be visible
                name = re.match(r'^diff --git a/(.*?) b/', section)
                self.omitted_files.append(name.group(1) if name else 'unknown file')
                continue
            
            # Extract filename from diff header
            match = re.match(r'^diff --git a/(.*?) b/', section)
            if match:
                filename = match.group(1)
                if self._is_excluded(filename):
                    print(f"[Debug] Filtering out excluded file: {filename}", file=sys.stderr)
                    continue
            
            filtered_sections.append(section)
        
        return ''.join(filtered_sections)


class SimpleClaudeRunner:
    """Simplified Claude Code runner for GitHub Actions."""
    
    def __init__(self, timeout_minutes: Optional[int] = None):
        """Initialize Claude runner.
        
        Args:
            timeout_minutes: Timeout for Claude execution (defaults to SUBPROCESS_TIMEOUT)
        """
        if timeout_minutes is None and os.environ.get('CLAUDECODE_TIMEOUT'):
            timeout_minutes = int(os.environ['CLAUDECODE_TIMEOUT'])
        if timeout_minutes is not None:
            self.timeout_seconds = timeout_minutes * 60
        else:
            self.timeout_seconds = SUBPROCESS_TIMEOUT
    
    def run_security_audit(self, repo_dir: Path, prompt: str) -> Tuple[bool, str, Dict[str, Any]]:
        """Run Claude Code security audit.
        
        Args:
            repo_dir: Path to repository directory
            prompt: Security audit prompt
            
        Returns:
            Tuple of (success, error_message, parsed_results)
        """
        if not repo_dir.exists():
            return False, f"Repository directory does not exist: {repo_dir}", {}
        
        # Check prompt size
        prompt_size = len(prompt.encode('utf-8'))
        if prompt_size > 1024 * 1024:  # 1MB
            print(f"[Warning] Large prompt size: {prompt_size / 1024 / 1024:.2f}MB", file=sys.stderr)
        
        deadline = time.monotonic() + self.timeout_seconds  # shared by all attempts
        bad_results = 0
        error = ''
        
        try:
            # HOME is a throwaway so no user configuration or credentials are in reach
            with tempfile.TemporaryDirectory() as home:
                NUM_RETRIES = 3
                attempt = 0
                while attempt < NUM_RETRIES:
                    if attempt:
                        time.sleep(5 * attempt)
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired('claude', self.timeout_seconds)
                    
                    # Use stdin for prompt to avoid "argument list too long" error
                    result = subprocess.run(
                        self._build_command(),
                        input=prompt,
                        cwd=repo_dir,
                        env=self._build_env(home),
                        capture_output=True,
                        text=True,
                        timeout=remaining
                    )
                    
                    try:
                        wrapper = json.loads(result.stdout)
                    except ValueError:
                        wrapper = None
                    wrapper = wrapper if isinstance(wrapper, dict) else {}
                    
                    if result.returncode != 0 or wrapper.get('is_error') or wrapper.get('subtype') == 'error_during_execution':
                        message = str(wrapper.get('result') or wrapper.get('error') or result.stderr)
                        if 'prompt is too long' in message.lower():
                            return False, "PROMPT_TOO_LONG", {}
                        error = f"Claude Code execution failed with return code {result.returncode}: {message[:500]}"
                        if re.search(r'failed to authenticate|API Error: 40[13]', message, re.IGNORECASE):
                            return False, error, {}  # Retrying can't fix a bad key
                        if RATE_LIMITED.search(message):
                            # Other repositories share the key. Wait for a turn, at varied intervals
                            # so that queued reviews don't all come back at the same moment.
                            pause = random.uniform(30, 90)
                            if time.monotonic() + pause >= deadline:
                                return False, error, {}
                            logger.warning('Z.ai is busy; trying again in %d seconds', pause)
                            time.sleep(pause)
                            continue
                        if 'API Error: 429' in message:
                            return False, error, {}  # Balance or plan limits need the account owner
                        attempt += 1
                        continue
                    
                    usage = wrapper.get('usage') or {}
                    logger.info('Review used %s input, %s cached and %s output tokens over %s turns',
                                usage.get('input_tokens'), usage.get('cache_read_input_tokens'),
                                usage.get('output_tokens'), wrapper.get('num_turns'))
                    
                    findings = self._extract_security_findings(wrapper)
                    if findings is not None:
                        return True, "", findings
                    
                    # Keep the raw reply out of the error: it may describe a vulnerability
                    error = "Failed to parse Claude output: no complete findings JSON in the reply"
                    bad_results += 1
                    if bad_results == 2:
                        break
                    attempt += 1
            
            return False, error, {}
            
        except subprocess.TimeoutExpired:
            return False, f"Claude Code execution timed out after {self.timeout_seconds // 60} minutes", {}
        except Exception as e:
            return False, f"Claude Code execution error: {str(e)}", {}
    
    @staticmethod
    def _build_command() -> List[str]:
        """Read-only tools, with settings, hooks, MCP servers and CLAUDE.md from the repository ignored."""
        return [
            'claude', '--print',
            '--output-format', 'json',
            '--model', cli_model_name(DEFAULT_CLAUDE_MODEL),
            '--restricted', '--safe-mode', '--strict-mcp-config', '--no-session-persistence',
            '--tools', 'Read,Grep,Glob',
        ]
    
    @staticmethod
    def _build_env(home: str) -> Dict[str, str]:
        """Minimal environment: the model's process gets the GLM key and no other credential."""
        passthrough = ('PATH', 'LANG', 'LC_ALL', 'TMPDIR', 'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY',
                       'http_proxy', 'https_proxy', 'no_proxy', 'NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE')
        env = {k: os.environ[k] for k in passthrough if k in os.environ}
        model = cli_model_name(DEFAULT_CLAUDE_MODEL)
        env.update({
            'HOME': home,
            'ANTHROPIC_BASE_URL': DEFAULT_BASE_URL,
            'ANTHROPIC_AUTH_TOKEN': os.environ.get(API_KEY_ENV, ''),
            'ANTHROPIC_MODEL': model,
            'ANTHROPIC_DEFAULT_OPUS_MODEL': model,
            'ANTHROPIC_DEFAULT_SONNET_MODEL': model,
            'ANTHROPIC_DEFAULT_HAIKU_MODEL': model,
            'API_TIMEOUT_MS': '600000',
            'CLAUDE_CODE_MAX_RETRIES': '4',  # run_security_audit retries on top of this
            'CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS': '1',
            'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC': '1',
            'DISABLE_AUTOUPDATER': '1',
        })
        return env
    
    def _extract_security_findings(self, claude_output: Any) -> Optional[Dict[str, Any]]:
        """Extract findings from Claude's reply, or None if the review isn't complete and well formed."""
        text = claude_output.get('result') if isinstance(claude_output, dict) else None
        if not isinstance(text, str):
            return None
        
        # The reply can quote code with braces, so collect every object that holds findings
        decoder = json.JSONDecoder()
        reports = []
        position = text.find('{')
        while position != -1:
            try:
                candidate, end = decoder.raw_decode(text, position)
                if isinstance(candidate, dict) and 'findings' in candidate:
                    reports.append(candidate)
            except ValueError:
                end = position + 1
            position = text.find('{', end)
        # Code under review can contain a fake report. If reports disagree, or one is buried in
        # something that isn't valid JSON, there's no telling which is real.
        if not reports or any(r != reports[0] for r in reports):
            return None
        report = reports[0]
        if text.count('"findings"') != json.dumps(report).count('"findings"') * len(reports):
            return None
        
        findings = report['findings']
        summary = report.get('analysis_summary')
        if isinstance(summary, dict) and summary.get('review_completed') is False:
            return None
        if not isinstance(findings, list):
            return None
        for finding in findings:
            if not isinstance(finding, dict) or not finding.get('file') or not finding.get('description'):
                return None
            severity = str(finding.get('severity', '')).upper()
            finding['severity'] = severity if severity in ('HIGH', 'MEDIUM', 'LOW') else 'MEDIUM'
        return report
    
    
    def validate_claude_available(self) -> Tuple[bool, str]:
        """Validate that Claude Code is available."""
        try:
            result = subprocess.run(
                ['claude', '--version'],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode == 0:
                # Also check if API key is configured
                if not os.environ.get(API_KEY_ENV):
                    return False, f"{API_KEY_ENV} environment variable is not set"
                return True, ""
            else:
                error_msg = f"Claude Code returned exit code {result.returncode}"
                if result.stderr:
                    error_msg += f". Stderr: {result.stderr}"
                if result.stdout:
                    error_msg += f". Stdout: {result.stdout}"
                return False, error_msg
                
        except subprocess.TimeoutExpired:
            return False, "Claude Code command timed out"
        except FileNotFoundError:
            return False, "Claude Code is not installed or not in PATH"
        except Exception as e:
            return False, f"Failed to check Claude Code: {str(e)}"




def get_environment_config() -> Tuple[str, int]:
    """Get and validate environment configuration.
    
    Returns:
        Tuple of (repo_name, pr_number)
        
    Raises:
        ConfigurationError: If required environment variables are missing or invalid
    """
    repo_name = os.environ.get('GITHUB_REPOSITORY')
    pr_number_str = os.environ.get('PR_NUMBER')
    
    if not repo_name:
        raise ConfigurationError('GITHUB_REPOSITORY environment variable required')
    
    if not pr_number_str:
        raise ConfigurationError('PR_NUMBER environment variable required')
    
    try:
        pr_number = int(pr_number_str)
    except ValueError:
        raise ConfigurationError(f'Invalid PR_NUMBER: {pr_number_str}')
        
    return repo_name, pr_number


def load_instructions(path: str, repo_dir: Path, client: GitHubActionClient, repo_name: str,
                      base_sha: Optional[str]) -> Optional[str]:
    """Read a custom instructions file from the repository.
    
    These instructions are trusted, so a pull request must not supply its own: with base_sha set,
    the file is read from the base branch instead of the checkout.
    """
    if not path:
        return None
    try:
        if base_sha:
            return client.get_file(repo_name, path, base_sha)
        return resolve_in_repo(repo_dir, path).read_text(encoding='utf-8')
    except (OSError, ValueError, requests.RequestException) as e:
        where = 'on the base branch' if base_sha else 'in the repository'
        raise ConfigurationError(f'Cannot read instructions file {path} {where}: {e}')


def make_scan_copy(repo_dir: Path, target: Path) -> Path:
    """Copy tracked files somewhere without .git, whose config may hold a checkout token."""
    if not (Path(repo_dir) / '.git').exists():
        return repo_dir
    # Not git archive: a repository can hide files from that with export-ignore
    subprocess.run(['git', 'checkout-index', '--all', f'--prefix={target}/'], cwd=repo_dir,
                   check=True, capture_output=True, timeout=300)
    return target


def initialize_clients() -> Tuple[GitHubActionClient, SimpleClaudeRunner]:
    """Initialize GitHub and Claude clients.
    
    Returns:
        Tuple of (github_client, claude_runner)
        
    Raises:
        ConfigurationError: If client initialization fails
    """
    try:
        github_client = GitHubActionClient()
    except Exception as e:
        raise ConfigurationError(f'Failed to initialize GitHub client: {str(e)}')
    
    try:
        claude_runner = SimpleClaudeRunner()
    except Exception as e:
        raise ConfigurationError(f'Failed to initialize Claude runner: {str(e)}')
        
    return github_client, claude_runner


def initialize_findings_filter(custom_filtering_instructions: Optional[str] = None) -> FindingsFilter:
    """Initialize findings filter based on environment configuration.
    
    Args:
        custom_filtering_instructions: Optional custom filtering instructions
        
    Returns:
        FindingsFilter instance
        
    Raises:
        ConfigurationError: If filter initialization fails
    """
    try:
        # Check if we should use Claude API filtering
        use_claude_filtering = os.environ.get('ENABLE_CLAUDE_FILTERING', 'false').lower() == 'true'
        api_key = os.environ.get(API_KEY_ENV)
        
        if use_claude_filtering and api_key:
            # Use full filtering with Claude API
            return FindingsFilter(
                use_hard_exclusions=True,
                use_claude_filtering=True,
                api_key=api_key,
                custom_filtering_instructions=custom_filtering_instructions
            )
        else:
            # Fallback to filtering with hard rules only
            return FindingsFilter(
                use_hard_exclusions=True,
                use_claude_filtering=False
            )
    except Exception as e:
        raise ConfigurationError(f'Failed to initialize findings filter: {str(e)}')



def run_security_audit(claude_runner: SimpleClaudeRunner, prompt: str) -> Dict[str, Any]:
    """Run the security audit with Claude Code.
    
    Args:
        claude_runner: Claude runner instance
        prompt: The security audit prompt
        
    Returns:
        Audit results dictionary
        
    Raises:
        AuditError: If the audit fails
    """
    # Get repo directory from environment or use current directory
    repo_path = os.environ.get('REPO_PATH')
    repo_dir = Path(repo_path) if repo_path else Path.cwd()
    success, error_msg, results = claude_runner.run_security_audit(repo_dir, prompt)
    
    if not success:
        raise AuditError(f'Security audit failed: {error_msg}')
        
    return results


def apply_findings_filter(findings_filter, original_findings: List[Dict[str, Any]], 
                         pr_context: Dict[str, Any], github_client: GitHubActionClient) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """Apply findings filter to reduce false positives.
    
    Args:
        findings_filter: Filter instance
        original_findings: Original findings from audit
        pr_context: PR context information
        github_client: GitHub client with exclusion logic
        
    Returns:
        Tuple of (kept_findings, excluded_findings, analysis_summary)
    """
    # Apply FindingsFilter
    filter_success, filter_results, filter_stats = findings_filter.filter_findings(
        original_findings, pr_context
    )
    
    if filter_success:
        kept_findings = filter_results.get('filtered_findings', [])
        excluded_findings = filter_results.get('excluded_findings', [])
        analysis_summary = filter_results.get('analysis_summary', {})
    else:
        # Filtering failed, keep all findings
        kept_findings = original_findings
        excluded_findings = []
        analysis_summary = {}
    
    # Apply final directory exclusion filtering
    final_kept_findings = []
    directory_excluded_findings = []
    
    for finding in kept_findings:
        if _is_finding_in_excluded_directory(finding, github_client):
            directory_excluded_findings.append(finding)
        else:
            final_kept_findings.append(finding)
    
    # Update excluded findings list
    all_excluded_findings = excluded_findings + directory_excluded_findings
    
    # Update analysis summary with directory filtering stats
    analysis_summary['directory_excluded_count'] = len(directory_excluded_findings)
    
    return final_kept_findings, all_excluded_findings, analysis_summary


def _is_finding_in_excluded_directory(finding: Dict[str, Any], github_client: GitHubActionClient) -> bool:
    """Check if a finding references a file in an excluded directory.
    
    Args:
        finding: Security finding dictionary
        github_client: GitHub client with exclusion logic
        
    Returns:
        True if finding should be excluded, False otherwise
    """
    file_path = finding.get('file', '')
    if not file_path:
        return False
    
    return github_client._is_excluded(file_path)


def finish(output: Dict[str, Any], code: int) -> None:
    """Publish the result to stdout and the job summary, then exit."""
    print(redact_secrets(json.dumps(output, indent=2)))
    summary_path = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary_path:
        details = os.environ.get('PUBLIC_DETAILS', 'true') == 'true'
        with open(summary_path, 'a', encoding='utf-8') as f:
            f.write(redact_secrets(render_summary(output, details)))
    sys.exit(code)


def load_change(client: GitHubActionClient, repo_dir: Path) -> Tuple[Dict[str, Any], str, List[str], Optional[str]]:
    """Load the PR or pushed range to review.
    
    Returns:
        Tuple of (change_data, diff, notes, skip_reason)
    """
    after = os.environ.get('PUSH_AFTER')
    if after:
        repo_name = os.environ['GITHUB_REPOSITORY']
        change = load_push_change(repo_dir, os.environ.get('PUSH_BEFORE', ''), after, repo_name,
                                  os.environ.get('GITHUB_ACTOR', 'unknown'))
        if already_reviewed_in_prs(client, repo_name, change.commits, os.environ.get('PUSH_BRANCH', '')):
            return change.data, '', change.notes, 'every pushed commit came from a pull request that was already reviewed.'
        change.data['files'] = [f for f in change.data['files'] if not client._is_excluded(f['filename'])]
        return change.data, client._filter_generated_files(change.diff), change.notes, None
    
    repo_name, pr_number = get_environment_config()
    data = client.get_pr_data(repo_name, pr_number)
    try:
        return data, client.get_pr_diff(repo_name, pr_number), [], None
    except requests.HTTPError as e:
        # GitHub refuses to render very large diffs
        if e.response is None or e.response.status_code != 406:
            raise
        head = data['head']['sha']
        diff = local_diff(repo_dir, client.get_merge_base(repo_name, data['base']['sha'], head), head)
        return data, client._filter_generated_files(diff), [], None


def main():
    """Main execution function for GitHub Action."""
    try:
        repo_dir = Path(os.environ.get('REPO_PATH') or Path.cwd())
        fail_on = os.environ.get('FAIL_ON_SEVERITY', 'none')
        
        # Validate all configuration before spending anything on a scan
        try:
            repo_name = os.environ.get('GITHUB_REPOSITORY')
            if not os.environ.get('PUSH_AFTER') or not repo_name:
                repo_name, _ = get_environment_config()
            meets_threshold([], fail_on)
            github_client, claude_runner = initialize_clients()
            custom_filtering_instructions, custom_scan_instructions = (
                load_instructions(os.environ.get(name, ''), repo_dir, github_client, repo_name,
                                  os.environ.get('PR_BASE_SHA'))
                for name in ('FALSE_POSITIVE_FILTERING_INSTRUCTIONS', 'CUSTOM_SECURITY_SCAN_INSTRUCTIONS'))
            findings_filter = initialize_findings_filter(custom_filtering_instructions)
        except ValueError as e:
            finish({'error': str(e)}, EXIT_CONFIGURATION_ERROR)
        
        # Validate Claude Code is available
        claude_ok, claude_error = claude_runner.validate_claude_available()
        if not claude_ok:
            finish({'error': f'Claude Code not available: {claude_error}'}, EXIT_GENERAL_ERROR)
        
        # Get the change under review
        try:
            change, diff, notes, skip_reason = load_change(github_client, repo_dir)
        except Exception as e:
            kind = 'push' if os.environ.get('PUSH_AFTER') else 'PR'
            finish({'error': f'Failed to fetch {kind} data: {str(e)}'}, EXIT_GENERAL_ERROR)
        
        identity = {'pr_number': change.get('number'), 'range': change.get('range'), 'repo': repo_name}
        if skip_reason:
            finish({**identity, 'skipped': skip_reason, 'findings': []}, EXIT_SUCCESS)
        
        omitted = github_client.omitted_files
        if isinstance(omitted, list) and omitted:
            notes.append(f'The diff of {len(omitted)} file(s) marked as generated was not reviewed: '
                         + ', '.join(omitted[:20]))
        
        # From here on, the model and the filter only see a copy without .git
        scan_copy = tempfile.TemporaryDirectory()
        repo_dir = make_scan_copy(repo_dir, Path(scan_copy.name))
        os.environ['REPO_PATH'] = str(repo_dir)
        
        # Run the audit, leaving the diff out if it can't fit
        def audit(include_diff: bool):
            prompt = get_security_audit_prompt(change, diff, include_diff=include_diff,
                                               custom_scan_instructions=custom_scan_instructions)
            return claude_runner.run_security_audit(repo_dir, prompt)
        
        include_diff = len(diff) <= MAX_DIFF_CHARS
        success, error_msg, results = audit(include_diff)
        if not success and error_msg == "PROMPT_TOO_LONG" and include_diff:
            include_diff = False
            success, error_msg, results = audit(False)
        if not include_diff:
            notes.append('The diff was too large for one review, so the changed files were read directly instead.')
        
        if not success:
            finish({**identity, 'error': f'Security audit failed: {error_msg}'}, EXIT_GENERAL_ERROR)
        
        # Filter findings to reduce false positives
        original_findings = results.get('findings', [])
        pr_context = {
            'repo_name': repo_name,
            'pr_number': change.get('number'),
            'title': change.get('title', ''),
            'description': change.get('body', '')
        }
        kept_findings, excluded_findings, analysis_summary = apply_findings_filter(
            findings_filter, original_findings, pr_context, github_client
        )
        kept_findings = annotate_findings(kept_findings, repo_dir)
        
        finish({
            **identity,
            'findings': kept_findings,
            'notes': notes,
            'analysis_summary': results.get('analysis_summary', {}),
            'filtering_summary': {
                'total_original_findings': len(original_findings),
                'excluded_findings': len(excluded_findings),
                'kept_findings': len(kept_findings),
                'filter_analysis': analysis_summary,
                'excluded_findings_details': excluded_findings  # Include full details of what was filtered
            }
        }, EXIT_FINDINGS if meets_threshold(kept_findings, fail_on) else EXIT_SUCCESS)
        
    except Exception as e:
        print(redact_secrets(json.dumps({'error': f'Unexpected error: {str(e)}'})))
        sys.exit(EXIT_CONFIGURATION_ERROR)


if __name__ == '__main__':
    main()
