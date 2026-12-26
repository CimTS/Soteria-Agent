#!/usr/bin/env node

// Publish Soteria findings from the current directory using the runner's gh CLI.
const fs = require('node:fs');
const childProcess = require('node:child_process');

class GitHubRequestFailed extends Error {}

function ghApi(endpoint, data) {
  const args = ['api', endpoint, '--method', data ? 'POST' : 'GET'];
  if (data) args.push('--input', '-');

  const result = childProcess.spawnSync('gh', args, {
    encoding: 'utf8',
    input: data ? JSON.stringify(data) : undefined,
    maxBuffer: 32 * 1024 * 1024,
    timeout: 30_000,
    killSignal: 'SIGKILL',
  });
  // GitHub errors and JSON parse exceptions can echo untrusted PR content.
  if (result.error || result.signal) throw new Error('GitHub CLI execution interrupted');
  if (result.status !== 0) throw new GitHubRequestFailed('GitHub API request failed');
  return JSON.parse(result.stdout);
}

function* pages(endpoint) {
  for (let page = 1; ; page++) {
    const items = ghApi(`${endpoint}?per_page=100&page=${page}`);
    if (!Array.isArray(items)) throw new Error('Expected a page of items');
    yield* items;
    if (items.length < 100) return;
  }
}

function addReactions(repo, commentId) {
  for (const content of ['+1', '-1']) {
    try {
      ghApi(`${repo}/pulls/comments/${commentId}/reactions`, { content });
    } catch {
      console.error('Could not add a reaction to a Soteria comment');
    }
  }
}

// Keep model text on one line per field. Disable Markdown links, images and mentions.
function plainText(value) {
  return String(value).replace(/\s+/g, ' ').trim()
    .replace(/[\\`*_\[\]<>~]/g, '\\$&')
    .replace(/:(?=\/\/)|www(?=\.)/gi, '$&\u200b')
    .replaceAll('@', '@\u200b');
}

function commentBody(finding) {
  const metadata = finding.extra?.metadata ?? finding.metadata;
  const message = finding.description || finding.message || finding.extra?.message || 'Security vulnerability detected';
  const severity = finding.severity || 'HIGH';
  const category = finding.category || metadata?.vulnerability_type || 'security_issue';
  const scenario = finding.exploit_scenario || metadata?.exploit_scenario;
  const recommendation = finding.recommendation || metadata?.recommendation;
  let body = `🤖 **Security Issue: ${plainText(message)}**\n\n`;
  body += `**Severity:** ${plainText(severity)}\n`;
  body += `**Category:** ${plainText(category)}\n`;
  body += '**Tool:** Soteria Agent\n';
  if (scenario) body += `\n**Exploit Scenario:** ${plainText(scenario)}\n`;
  if (recommendation) body += `\n**Recommendation:** ${plainText(recommendation)}\n`;
  return body.trimEnd();
}

function commentKey(comment) {
  return JSON.stringify([comment.path, comment.side ?? 'RIGHT', comment.original_line ?? comment.line, comment.body.trimEnd()]);
}

function publish(env) {
  if (env.SILENCE_SOTERIA_COMMENTS === 'true') return;
  const findings = JSON.parse(fs.readFileSync('findings.json', 'utf8'));
  if (!Array.isArray(findings)) throw new Error('Expected an array of findings');
  if (!findings.length) return;

  const { pull_request: pr } = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
  const sha = pr?.head?.sha;
  const validRepo = /^[a-z0-9][a-z0-9_-]*\/(?!\.{1,2}$)[a-z0-9_.-]+$/i.test(env.GITHUB_REPOSITORY);
  if (!validRepo || !Number.isSafeInteger(pr?.number) || pr.number < 1 || !sha) {
    throw new Error('Missing pull request context');
  }
  const repo = `/repos/${env.GITHUB_REPOSITORY}`;
  const pull = `${repo}/pulls/${pr.number}`;
  const files = new Set();
  for (const file of pages(`${pull}/files`)) files.add(file.filename);

  const pending = new Map();
  for (const finding of findings) {
    const path = finding.file || finding.path;
    const line = finding.line ?? finding.start?.line;
    if (!files.has(path) || !Number.isSafeInteger(line) || line < 1) continue;
    const side = finding.side === 'LEFT' ? 'LEFT' : 'RIGHT';
    const comment = { path, line, side, body: commentBody(finding) };
    pending.set(commentKey(comment), comment);
  }
  if (!pending.size) {
    console.log('No findings to comment on the PR diff');
    return;
  }

  // GitHub can re-map older comments to the current commit. Deduplicate only
  // findings actually posted for this head, including partially completed retries.
  let viewerId;
  for (const comment of pages(`${pull}/comments`)) {
    if ((comment.original_commit_id ?? comment.commit_id) !== sha || !comment.body) continue;
    const key = commentKey(comment);
    if (!pending.has(key)) continue;
    // Installation tokens cannot use /user. The workflow's built-in token
    // posts as github-actions[bot]. For personal tokens verify the account ID.
    const user = comment.user;
    if (user?.type === 'Bot' && user.login === 'github-actions[bot]') {
      pending.delete(key);
      continue;
    }
    if (!Number.isSafeInteger(user?.id) || user.id < 1) continue;
    if (viewerId === undefined) {
      try {
        viewerId = ghApi('/user').id ?? null;
      } catch {
        viewerId = null;
      }
    }
    if (viewerId === user.id) pending.delete(key);
  }
  if (!pending.size) {
    console.log('Soteria already posted these findings for this commit');
    return;
  }

  const comments = [...pending.values()];
  let review;
  try {
    review = ghApi(`${pull}/reviews`, { commit_id: sha, event: 'COMMENT', comments });
  } catch (error) {
    // A timeout or unreadable response may be a successful write. Do not
    // immediately repost the same comments when the outcome is unknown.
    if (!(error instanceof GitHubRequestFailed)) throw error;
    // An out-of-diff line can invalidate the entire review. Retry each comment
    // separately so the valid ones still appear.
    console.log('Could not create a review. Trying individual comments.');
    let failed = 0;
    for (const comment of comments) {
      try {
        const response = ghApi(`${pull}/comments`, { ...comment, commit_id: sha });
        if (response.id) addReactions(repo, response.id);
      } catch {
        failed++;
      }
    }
    if (failed) {
      console.error(`Could not publish ${failed} inline comments`);
      throw new Error('Incomplete review');
    }
    return;
  }

  console.log(`Created a Soteria review with ${comments.length} inline comments`);
  if (review.id) {
    try {
      for (const comment of pages(`${pull}/reviews/${review.id}/comments`)) {
        if (comment.id) addReactions(repo, comment.id);
      }
    } catch {
      console.error('Could not retrieve review comments for reactions');
    }
  }
}

function run(env = process.env) {
  try {
    publish(env);
    return 0;
  } catch {
    console.error('Soteria could not publish the PR findings. Check the input files and GitHub permissions.');
    return 1;
  }
}

if (require.main === module) process.exitCode = run();
module.exports = { run };
