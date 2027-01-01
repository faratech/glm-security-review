"""Post-processing of findings: identity, redaction, thresholds and the job summary."""

import hashlib
import os
from pathlib import Path
from typing import Any, Dict, List

from claudecode.constants import API_KEY_ENV

NEARBY_LINES = 3
SEVERITY_RANK = {'LOW': 1, 'MEDIUM': 2, 'HIGH': 3}


def redact_secrets(text: str) -> str:
    """Remove the credentials this process holds from text that will be published."""
    for name in (API_KEY_ENV, 'GITHUB_TOKEN'):
        value = os.environ.get(name, '')
        if len(value) >= 8:
            text = text.replace(value, '[REDACTED]')
    return text


def resolve_in_repo(repo_dir: Path, file_path: str) -> Path:
    """Resolve a model-supplied path, refusing anything outside the repository."""
    root = Path(repo_dir).resolve()
    path = (root / file_path).resolve()
    if not path.is_relative_to(root):
        raise ValueError(f'Path is outside the repository: {file_path}')
    return path


def _read_lines(repo_dir: Path, file_path: str) -> List[str]:
    try:
        text = resolve_in_repo(repo_dir, file_path).read_text(encoding='utf-8', errors='replace')
        return [line.strip() for line in text.splitlines()]
    except (OSError, ValueError):
        return []


def _fingerprint(path: str, anchor: str) -> str:
    return hashlib.sha256(f'{path}\0{anchor}'.encode('utf-8', 'replace')).hexdigest()[:16]


def annotate_findings(findings: List[Dict[str, Any]], repo_dir: Path) -> List[Dict[str, Any]]:
    """Normalize paths and add a fingerprint that survives line shifts and rewording.

    `nearby` holds the fingerprints of the surrounding lines, so the reporters can recognize a finding
    that an earlier run placed a line or two away.
    """
    annotated = []
    for finding in findings:
        path = str(finding.get('file', '')).removeprefix('./')
        try:
            line = max(int(finding.get('line') or 1), 1)
        except (TypeError, ValueError):
            line = 1
        lines = _read_lines(repo_dir, path)
        # Without readable line text, the line number is the best identity available
        anchor = (lines[line - 1] if line <= len(lines) else '') or f'line {line}'
        around = lines[max(line - 1 - NEARBY_LINES, 0):line + NEARBY_LINES]
        annotated.append({**finding, 'file': path, 'line': line, 'fingerprint': _fingerprint(path, anchor),
                          'nearby': sorted({_fingerprint(path, text) for text in around if text})})
    return annotated


def meets_threshold(findings: List[Dict[str, Any]], level: str) -> bool:
    """Whether any finding is at or above the fail-on-severity level."""
    level = (level or 'none').strip().upper()
    if level == 'NONE':
        return False
    if level not in SEVERITY_RANK:
        raise ValueError(f"fail-on-severity must be none, low, medium or high, not '{level.lower()}'")
    return any(SEVERITY_RANK.get(str(f.get('severity', '')).upper(), 3) >= SEVERITY_RANK[level] for f in findings)


def _cell(value: Any) -> str:
    text = str(value).replace('\n', ' ').replace('|', '\\|')
    return text.replace('<', '&lt;').replace('![', '! [').replace('@', '@\u200b')


def render_summary(output: Dict[str, Any], details: bool) -> str:
    """Markdown for the job summary. With details=False it reveals only counts."""
    lines = ['## GLM security review', '']
    if output.get('error'):
        return '\n'.join(lines + [f"**The review did not complete:** {_cell(output['error'])}", ''])
    if output.get('skipped'):
        return '\n'.join(lines + [f"Skipped: {_cell(output['skipped'])}", ''])

    findings = output.get('findings', [])
    counts = {s: sum(f.get('severity') == s for f in findings) for s in ('HIGH', 'MEDIUM', 'LOW')}
    lines.append(f"**{len(findings)} finding(s)**: " + ', '.join(f'{n} {s.lower()}' for s, n in counts.items()))
    if findings and details:
        lines += ['', '| Severity | Location | Finding |', '|---|---|---|']
        lines += [f"| {_cell(f.get('severity'))} | {_cell(f.get('file'))}:{f.get('line')} | {_cell(f.get('description'))} |"
                  for f in findings]
    elif findings:
        lines += ['', 'Details are in the repository\'s code scanning alerts, because this page is public.']

    notes = list(output.get('notes', []))
    failures = output.get('filtering_summary', {}).get('filter_analysis', {}).get('filter_failures', 0)
    if failures:
        notes.append(f'The false-positive check failed for {failures} finding(s), so they were kept unchecked.')
    if notes:
        lines += [''] + [f'- {_cell(n)}' for n in notes]
    return '\n'.join(lines + [''])
