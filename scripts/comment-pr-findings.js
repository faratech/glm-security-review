#!/usr/bin/env node

/**
 * Comments on a PR with findings that haven't been reported there yet.
 */

const { ghApi, ghList, readFindings, normalize, onlyNew, commentableLines, describe, readEvent, sanitize } = require('./lib.js');

const INTRO = 'These findings are on lines outside this diff, so they can\'t be shown inline:';

/** File names come from the code under review, so they need the same care as model text. */
const location = (file, line) => `\`${sanitize(file).replace(/`/g, '')}:${line}\``;

function asBody(findings) {
  return [INTRO, ...findings.map((f) => `${location(f.file, f.line)}\n\n${describe(f)}`)].join('\n\n---\n\n');
}

/** Build the review to post, or null when everything is already reported. */
function planReview(rawFindings, prFiles, existingPosts, commitSha) {
  const findings = onlyNew(rawFindings.map(normalize), existingPosts);
  if (findings.length === 0) return null;

  const lines = new Map(prFiles.map((f) => [f.filename, commentableLines(f.patch)]));
  const inline = findings.filter((f) => lines.get(f.file)?.has(f.line));
  const outside = findings.filter((f) => !inline.includes(f));
  const review = {
    commit_id: commitSha,
    event: 'COMMENT',
    comments: inline.map((f) => ({ path: f.file, line: f.line, side: 'RIGHT', body: describe(f) })),
  };
  if (outside.length > 0) review.body = asBody(outside);
  return review;
}

/** Thumbs up/down on each comment, for quick feedback. Cosmetic, so failures are only logged. */
function addReactions(repo, number, reviewId) {
  try {
    for (const comment of ghList(`/repos/${repo}/pulls/${number}/reviews/${reviewId}/comments`)) {
      for (const content of ['+1', '-1']) {
        ghApi(`/repos/${repo}/pulls/comments/${comment.id}/reactions`, 'POST', { content });
      }
    }
  } catch (error) {
    console.error('Failed to add reactions:', error.message);
  }
}

async function run() {
  try {
    const findings = readFindings();
    if (!findings) {
      console.log('Could not read findings file');
      return;
    }
    if (findings.length === 0) return;

    const repo = process.env.GITHUB_REPOSITORY;
    const pr = readEvent().pull_request;
    const base = `/repos/${repo}/pulls/${pr.number}`;
    const existing = [...ghList(`${base}/comments`), ...ghList(`${base}/reviews`)];
    const review = planReview(findings, ghList(`${base}/files`), existing, pr.head.sha);
    if (!review) {
      console.log('All findings are already reported on this PR');
      return;
    }

    let response;
    try {
      response = ghApi(`${base}/reviews`, 'POST', review);
    } catch (error) {
      // One rejected line fails the whole review, so fall back to a body that can't be rejected for that
      console.error('Inline review was rejected, posting without inline comments:', error.message);
      const all = review.comments.map((c) => `${location(c.path, c.line)}\n\n${c.body}`);
      ghApi(`${base}/reviews`, 'POST', {
        commit_id: review.commit_id, event: 'COMMENT', body: [...(review.body ? [review.body] : []), ...all].join('\n\n---\n\n'),
      });
      return;
    }
    console.log(`Created review with ${review.comments.length} inline comments`);
    if (response && response.id) addReactions(repo, pr.number, response.id);
  } catch (error) {
    console.error('Failed to comment on PR:', error);
    process.exit(1);
  }
}

module.exports = { planReview, run };
if (require.main === module) run();
