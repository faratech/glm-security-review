#!/usr/bin/env node

/**
 * Reports findings from a push to the main branch.
 *
 * Private repositories get an issue. Public ones get a SARIF file for code scanning, whose alerts
 * only people with write access can see: an issue would publish an unfixed vulnerability.
 */

const fs = require('fs');
const { ghApi, ghList, readFindings, normalize, onlyNew, describe } = require('./lib.js');

const MAX_ISSUE_BODY = 60000; // GitHub's limit is 65536
const LEVELS = { HIGH: 'error', MEDIUM: 'warning', LOW: 'note' };
const SCORES = { HIGH: '8.0', MEDIUM: '5.0', LOW: '2.0' };

const plural = (n) => `${n} finding${n === 1 ? '' : 's'}`;

/** Build the issue to open, or null when everything is already reported. */
function planIssue(rawFindings, existingIssues, repo, sha) {
  const findings = onlyNew(rawFindings.map(normalize), existingIssues);
  if (findings.length === 0) return null;
  let body = `Security review of \`${sha.slice(0, 12)}\` found ${plural(findings.length)}. `
    + 'Closing this issue stops these findings from being reported again.';
  let shown = 0;
  for (const f of findings) {
    const url = `https://github.com/${repo}/blob/${sha}/${f.file.split('/').map(encodeURIComponent).join('/')}#L${f.line}`;
    const section = `\n\n---\n\n${url}\n\n${describe(f)}`;
    if (body.length + section.length > MAX_ISSUE_BODY) break;
    body += section;
    shown++;
  }
  if (shown < findings.length) body += `\n\n---\n\n${findings.length - shown} more finding(s) are in the workflow artifact.`;
  return { title: `Security review: ${plural(findings.length)} in ${sha.slice(0, 7)}`, body };
}

function buildSarif(rawFindings) {
  const findings = rawFindings.map(normalize);
  const id = (f) => `glm/${String(f.category).toLowerCase().replace(/[^a-z0-9]+/g, '-')}/${String(f.severity).toLowerCase()}`;
  const rules = new Map(findings.map((f) => [id(f), {
    id: id(f),
    shortDescription: { text: String(f.category).replace(/_/g, ' ') },
    properties: { tags: ['security'], 'security-severity': SCORES[f.severity] || SCORES.MEDIUM },
  }]));
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'GLM Security Review', informationUri: 'https://github.com/faratech/glm-security-review', rules: [...rules.values()] } },
      results: findings.map((f) => ({
        ruleId: id(f),
        level: LEVELS[f.severity] || 'warning',
        message: { text: [f.description, f.exploit_scenario && `Exploit scenario: ${f.exploit_scenario}`, f.recommendation && `Recommendation: ${f.recommendation}`].filter(Boolean).join('\n\n') },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line } } }],
        partialFingerprints: { 'glmSecurity/v1': f.fingerprint },
      })),
    }],
  };
}

async function run() {
  try {
    const findings = readFindings();
    if (!findings || findings.length === 0) {
      console.log('No findings to report');
      return;
    }
    if (process.env.REPORT_AS === 'sarif') {
      fs.writeFileSync(process.env.SARIF_FILE, JSON.stringify(buildSarif(findings)));
      console.log(`Prepared ${plural(findings.length)} for code scanning`);
      return;
    }
    const repo = process.env.GITHUB_REPOSITORY;
    const existing = ghList(`/repos/${repo}/issues?state=all&creator=${encodeURIComponent('github-actions[bot]')}`);
    const issue = planIssue(findings, existing, repo, process.env.PUSH_AFTER);
    if (!issue) {
      console.log('All findings are already reported in issues');
      return;
    }
    console.log(`Opened ${ghApi(`/repos/${repo}/issues`, 'POST', issue).html_url}`);
  } catch (error) {
    console.error('Failed to report findings:', error.message);
    process.exit(1);
  }
}

module.exports = { planIssue, buildSarif, run };
if (require.main === module) run();
