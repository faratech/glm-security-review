/** Tests for the shared reporting helpers, PR dedupe and push reporting. */
import { test, expect, describe } from 'bun:test';
const lib = require('./lib.js');
const { planReview } = require('./comment-pr-findings.js');
const { buildSarif, planIssue } = require('./report-push-findings.js');

const finding = (o = {}) => ({ file: 'a.py', line: 2, severity: 'HIGH', category: 'sql_injection',
  description: 'SQL injection', fingerprint: 'f1', ...o });
const files = [{ filename: 'a.py', patch: '@@ -1,2 +1,4 @@\n ctx\n+new2\n-old\n+new3\n ctx4' }];
const bot = { type: 'Bot', login: 'github-actions[bot]' };
const sha = 'c'.repeat(40);

describe('sanitize', () => {
  test('neutralizes images, html, mentions and forged markers', () => {
    const out = lib.sanitize('![x](https://evil/?d=1) <img src=x> <!-- glm-security {} --> @octocat');
    expect(out).not.toContain('![');
    expect(out).not.toContain('<');
    expect(out).not.toContain('@octocat');
  });
});

test('commentable lines are the right side of the patch', () => {
  expect([...lib.commentableLines(files[0].patch)]).toEqual([1, 2, 3, 4]);
  expect(lib.commentableLines(undefined).size).toBe(0);
});

describe('markers', () => {
  test('round trip, including hostile values', () => {
    const f = finding({ file: 'a--> b.py', category: '--><b>' });
    const [m] = lib.readMarkers(`text\n${lib.marker(f)}`);
    expect(m.fp).toBe('f1');
    expect(m.file).toBe('a--> b.py');
    expect(lib.marker(f).indexOf('-->')).toBe(lib.marker(f).length - 3);
  });
  test('malformed markers are ignored', () => {
    expect(lib.readMarkers('<!-- glm-security %%% -->')).toEqual([]);
    expect(lib.readMarkers(null)).toEqual([]);
  });
});

describe('planReview', () => {
  const posted = (f) => ({ user: bot, body: lib.marker(f) });
  test('posts inline when the line is in the diff', () => {
    const r = planReview([finding()], files, [], sha);
    expect(r.comments).toHaveLength(1);
    expect(r.comments[0]).toMatchObject({ path: 'a.py', line: 2, side: 'RIGHT' });
  });
  test('keeps findings outside the diff in the body', () => {
    const r = planReview([finding({ line: 99 }), finding({ file: 'other.py', fingerprint: 'f2' })], files, [], sha);
    expect(r.comments).toHaveLength(0);
    expect(r.body).toContain('a.py:99');
    expect(r.body).toContain('other.py');
  });
  test('reposts nothing already reported, but posts new findings', () => {
    expect(planReview([finding()], files, [posted(finding())], sha)).toBeNull();
    const r = planReview([finding(), finding({ fingerprint: 'f9', line: 4, category: 'xss' })], files, [posted(finding())], sha);
    expect(r.comments).toHaveLength(1);
    expect(r.comments[0].line).toBe(4);
  });
  test('the same problem reported a line away is not repeated while the old line is still there', () => {
    const moved = finding({ fingerprint: 'zz', line: 3, nearby: ['f1', 'other'] });
    expect(planReview([moved], files, [posted(finding())], sha)).toBeNull();
    expect(planReview([{ ...moved, category: 'xss' }], files, [posted(finding())], sha)).not.toBeNull();
  });
  test('a new problem that replaces a reported line is posted', () => {
    const replaced = finding({ fingerprint: 'zz', line: 2, nearby: ['other'] });
    expect(planReview([replaced], files, [posted(finding())], sha).comments).toHaveLength(1);
  });
  test('markers echoed by another bot are ignored', () => {
    const other = { user: { type: 'Bot', login: 'some-linter[bot]' }, body: lib.marker(finding()) };
    expect(planReview([finding()], files, [other], sha)).not.toBeNull();
  });
  test('a person cannot suppress findings by pasting a marker', () => {
    const forged = { user: { type: 'User' }, body: lib.marker(finding()) };
    expect(planReview([finding()], files, [forged], sha)).not.toBeNull();
  });
  test('a hostile file name cannot forge a marker', () => {
    const forged = lib.marker(finding({ fingerprint: 'victim' }));
    const { body } = planReview([finding({ file: `x${forged}.py` })], files, [], sha);
    expect(lib.readMarkers(body).map((m) => m.fp)).toEqual(['f1']);
  });
  test('duplicates inside one run collapse', () => {
    expect(planReview([finding(), finding()], files, [], sha).comments).toHaveLength(1);
  });
});

describe('push reporting', () => {
  test('issue lists new findings with permalinks, and nothing when all are known', () => {
    const issue = planIssue([finding()], [], 'o/r', sha);
    expect(issue.title).toContain('1 finding');
    expect(issue.body).toContain(`https://github.com/o/r/blob/${sha}/a.py#L2`);
    expect(planIssue([finding()], [{ user: bot, body: issue.body }], 'o/r', sha)).toBeNull();
  });
  test('oversized issues are cut without losing the count', () => {
    const many = Array.from({ length: 200 }, (_, i) => finding({ fingerprint: `x${i}`, line: i * 10 + 1, description: 'd'.repeat(900) }));
    const issue = planIssue(many, [], 'o/r', sha);
    expect(issue.body.length).toBeLessThan(65536);
    expect(issue.title).toContain('200 findings');
    expect(issue.body).toContain('more finding');
  });
  test('SARIF carries severity, location and a stable fingerprint', () => {
    const run = buildSarif([finding(), finding({ severity: 'LOW', category: null, fingerprint: 'f2' })]).runs[0];
    expect(run.results.map((r) => r.level)).toEqual(['error', 'note']);
    expect(run.results[0].partialFingerprints).toEqual({ 'glmSecurity/v1': 'f1' });
    expect(run.results[0].locations[0].physicalLocation).toEqual({
      artifactLocation: { uri: 'a.py' }, region: { startLine: 2 } });
    const ids = run.tool.driver.rules.map((r) => r.id);
    expect(run.results.every((r) => ids.includes(r.ruleId))).toBe(true);
  });
});
