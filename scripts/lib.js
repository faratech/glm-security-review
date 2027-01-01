/** Helpers shared by the PR and push reporters. */

const fs = require('fs');
const childProcess = require('child_process');

const MARKER = /<!-- glm-security ([A-Za-z0-9_-]+) -->/g;
const REPORTER = 'github-actions[bot]';

/** Call the GitHub API through the gh CLI. Arguments are passed as an array, so nothing is shell-parsed. */
function ghApi(endpoint, method = 'GET', data = null) {
  const args = ['api', endpoint, '--method', method];
  if (data) args.push('--input', '-');
  const result = childProcess.spawnSync('gh', args, {
    encoding: 'utf8',
    input: data ? JSON.stringify(data) : undefined,
    stdio: ['pipe', 'pipe', 'pipe'],
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error) throw new Error(`Failed to spawn gh process: ${result.error.message}`);
  if (result.status !== 0) throw new Error(`gh process exited with code ${result.status}: ${result.stderr}`);
  return JSON.parse(result.stdout);
}

/** Fetch every page of a list endpoint. */
function ghList(endpoint) {
  const items = [];
  for (let page = 1; ; page++) {
    const sep = endpoint.includes('?') ? '&' : '?';
    const batch = ghApi(`${endpoint}${sep}per_page=100&page=${page}`);
    if (!Array.isArray(batch)) return items;
    items.push(...batch);
    if (batch.length < 100) return items;
  }
}

/** Findings left by the audit step, or null if there is no readable file. */
function readFindings() {
  try {
    return JSON.parse(fs.readFileSync('findings.json', 'utf8'));
  } catch (e) {
    return null;
  }
}

/** Accept both this tool's findings and Semgrep-style ones. */
function normalize(f) {
  const extra = f.extra || {};
  const meta = extra.metadata || {};
  const out = {
    file: f.file || f.path || '',
    line: Number(f.line || (f.start && f.start.line)) || 1,
    severity: f.severity || 'HIGH',
    category: f.category || 'security_issue',
    description: f.description || extra.message || 'Security vulnerability detected',
    exploit_scenario: f.exploit_scenario || meta.exploit_scenario,
    recommendation: f.recommendation || meta.recommendation,
  };
  out.fingerprint = f.fingerprint || `${out.file}:${out.line}`;
  out.nearby = f.nearby || [];
  return out;
}

/**
 * Model output can be steered by the code under review. Images would load attacker-chosen URLs when
 * the comment is viewed, and HTML comments could forge our markers.
 */
function sanitize(text) {
  return String(text ?? '').replace(/</g, '&lt;').replace(/!\[/g, '!\u200b[').replace(/@/g, '@\u200b');
}

/** Hidden identity of a finding, used to recognize it on later runs. */
function marker(f) {
  const data = { fp: f.fingerprint, file: f.file, line: f.line, cat: f.category };
  return `<!-- glm-security ${Buffer.from(JSON.stringify(data)).toString('base64url')} -->`;
}

function readMarkers(body) {
  const found = [];
  for (const [, encoded] of String(body ?? '').matchAll(MARKER)) {
    try {
      found.push(JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')));
    } catch (e) { /* not ours */ }
  }
  return found;
}

/**
 * Drop findings already reported in `posts`, and repeats within this run. Only posts by the workflow's
 * own account count, because other bots may echo text that a PR author controls.
 *
 * The model sometimes reports the same problem a line or two away, so a finding also counts as known if
 * the line reported earlier is still close by. If that line has been replaced, the finding is new.
 */
function onlyNew(findings, posts) {
  const known = posts.filter((p) => p.user && p.user.login === REPORTER).flatMap((p) => readMarkers(p.body));
  const fresh = [];
  for (const f of findings) {
    const seen = known.some((k) => k.fp === f.fingerprint
      || (k.cat === f.category && f.nearby.includes(k.fp)));
    if (seen) continue;
    fresh.push(f);
    known.push({ fp: f.fingerprint });
  }
  return fresh;
}

/** Line numbers on the new side of a patch, the only ones GitHub accepts inline comments on. */
function commentableLines(patch) {
  const lines = new Set();
  for (const [, start, count] of String(patch ?? '').matchAll(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/gm)) {
    for (let i = 0; i < Number(count ?? 1); i++) lines.add(Number(start) + i);
  }
  return lines;
}

function describe(f) {
  let text = `🤖 **Security Issue: ${sanitize(f.description)}**\n\n`;
  text += `**Severity:** ${sanitize(f.severity)}\n`;
  text += `**Category:** ${sanitize(f.category)}\n`;
  text += '**Tool:** GLM Security Review\n';
  if (f.exploit_scenario) text += `\n**Exploit Scenario:** ${sanitize(f.exploit_scenario)}\n`;
  if (f.recommendation) text += `\n**Recommendation:** ${sanitize(f.recommendation)}\n`;
  return `${text}\n${marker(f)}`;
}

function readEvent() {
  const path = process.env.GITHUB_EVENT_PATH;
  return path ? JSON.parse(fs.readFileSync(path, 'utf8')) : {};
}

module.exports = { ghApi, ghList, readFindings, normalize, sanitize, marker, readMarkers, onlyNew, commentableLines, describe, readEvent };
