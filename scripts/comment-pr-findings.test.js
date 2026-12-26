const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const childProcess = require('node:child_process');
const { run } = require('./comment-pr-findings.js');

const env = { GITHUB_REPOSITORY: 'owner/repo', GITHUB_EVENT_PATH: '/events/pr.json' };
const event = { pull_request: { number: 123, head: { sha: 'abc123' } } };
const pull = '/repos/owner/repo/pulls/123';
const finding = { file: 'test.py', line: 10, description: 'Unsafe deserialization' };

// Mock the process boundary so tests exercise the actual gh CLI arguments,
// stdin payload and CLI exit status without a token, network or dependencies.
function fixture(t, {
  findings = [finding], eventData = event, rawFindings, files = [{ filename: 'test.py' }],
  existing = [], review = {}, reviewComments = [], fail = () => false, variables = {},
  viewer = { id: 555 }, timeoutAt,
} = {}) {
  const calls = [];
  const logs = [];
  t.mock.method(console, 'log', (...args) => logs.push(args.join(' ')));
  t.mock.method(console, 'error', (...args) => logs.push(args.join(' ')));
  t.mock.method(fs, 'readFileSync', (path, encoding) => {
    assert.equal(encoding, 'utf8');
    if (path === env.GITHUB_EVENT_PATH) return JSON.stringify(eventData);
    assert.equal(path, 'findings.json');
    if (rawFindings === null) throw new Error('File missing');
    return rawFindings ?? JSON.stringify(findings);
  });
  t.mock.method(childProcess, 'spawnSync', (cmd, args, options) => {
    const [request, query] = args[1].split('?');
    const method = args[3];
    const data = options.input && JSON.parse(options.input);
    calls.push({ cmd, args, request, method, data, timeout: options.timeout, killSignal: options.killSignal });
    if (request === timeoutAt) return { error: new Error('ETIMEDOUT'), status: null };
    if (fail(request, method, data)) return { status: 1, stderr: '::error::untrusted text' };
    let response;
    if (request === '/user' && method === 'GET') {
      response = viewer;
    } else if (method === 'GET') {
      const page = Number(new URLSearchParams(query).get('page'));
      const all = {
        [`${pull}/files`]: files,
        [`${pull}/comments`]: existing,
        [`${pull}/reviews/17/comments`]: reviewComments,
      }[request];
      response = all.slice((page - 1) * 100, page * 100);
    } else if (request === `${pull}/reviews`) {
      response = review;
    } else {
      response = { id: 41 };
    }
    return { status: 0, stdout: JSON.stringify(response) };
  });
  const status = run({ ...env, ...variables });
  const posts = calls.filter(call => call.method === 'POST');
  for (const { cmd, args, method } of calls) {
    assert.equal(cmd, 'gh');
    assert.deepEqual(args, ['api', args[1], '--method', method, ...(method === 'POST' ? ['--input', '-'] : [])]);
  }
  return { status, calls, logs: logs.join('\n'), posts, payload: posts[0]?.data };
}

test('publishes a review bound to the event PR and commit with right-side line numbers', t => {
  const { status, posts, payload } = fixture(t);
  assert.equal(status, 0);
  assert.equal(posts.length, 1);
  assert.equal(posts[0].request, `${pull}/reviews`);
  assert.equal(payload.commit_id, 'abc123');
  assert.equal(payload.event, 'COMMENT');
  assert.equal(payload.comments.length, 1);
  const [comment] = payload.comments;
  assert.equal(comment.path, 'test.py');
  assert.equal(comment.line, 10);
  assert.equal(comment.side, 'RIGHT');
  assert.match(comment.body, /Unsafe deserialization/);
  assert.ok(comment.body.includes('**Tool:** Soteria Agent'));
  assert.ok(comment.body.includes('**Severity:** HIGH'));
  assert.ok(comment.body.includes('**Category:** security\\_issue'));
});

test('includes severity, category, scenario and remediation for Soteria findings', t => {
  const { payload } = fixture(t, { findings: [{
    ...finding, severity: 'MEDIUM', category: 'validation',
    exploit_scenario: 'Unexpected input', recommendation: 'Use a parser',
  }] });
  const body = payload.comments[0].body;
  for (const field of ['MEDIUM', 'validation', 'Unexpected input', 'Use a parser']) {
    assert.ok(body.includes(field));
  }
});

test('also accepts path/start, extra.message and metadata fields', t => {
  const { payload } = fixture(t, { findings: [
    { path: 'test.py', start: { line: 9 }, extra: {
      message: 'Insecure pickle loads', metadata: { recommendation: 'Parse JSON instead' },
    } },
    { path: 'test.py', start: { line: 14 }, extra: { message: 'Unsafe YAML deserialization' } },
    { file: 'test.py', line: 15, message: 'Review required', metadata: { vulnerability_type: 'validation' } },
  ] });
  const comments = payload.comments;
  assert.equal(comments[0].line, 9);
  assert.match(comments[0].body, /Insecure pickle loads/);
  assert.match(comments[0].body, /Parse JSON instead/);
  assert.match(comments[1].body, /Unsafe YAML deserialization/);
  assert.match(comments[2].body, /Review required/);
  assert.match(comments[2].body, /validation/);
});

test('posts all eight findings across two pages of changed files', t => {
  const findings = Array.from({ length: 8 }, (_, i) => ({ ...finding, file: `test${i}.py` }));
  const files = [
    ...Array.from({ length: 99 }, (_, i) => ({ filename: `other${i}.py` })),
    ...findings.map(f => ({ filename: f.file })),
  ];
  const { calls, payload } = fixture(t, { findings, files });
  assert.equal(calls[1].args[1], `${pull}/files?per_page=100&page=2`);
  assert.equal(payload.comments.length, 8);
});

for (const [name, options, expected] of [
  ['no findings', { findings: [] }, 0],
  ['silenced comments', { variables: { SILENCE_SOTERIA_COMMENTS: 'true' } }, 0],
  ['missing findings file', { rawFindings: null }, 1],
  ['malformed JSON', { rawFindings: '::error::untrusted text' }, 1],
  ['malformed findings list', { findings: {} }, 1],
  ['missing PR context', { eventData: {} }, 1],
  ['zero PR number', { eventData: { pull_request: { ...event.pull_request, number: 0 } } }, 1],
  ['negative PR number', { eventData: { pull_request: { ...event.pull_request, number: -1 } } }, 1],
  ['missing repository name', { variables: { GITHUB_REPOSITORY: 'owner/' } }, 1],
  ['a non-repository API path', { variables: { GITHUB_REPOSITORY: 'owner/repo/comments' } }, 1],
  ['a parent directory', { variables: { GITHUB_REPOSITORY: 'owner/..' } }, 1],
  ['a repository with a query string', { variables: { GITHUB_REPOSITORY: 'owner/repo?x' } }, 1],
]) {
  test(`no API requests for ${name}`, t => {
    const { status, calls, logs } = fixture(t, options);
    assert.equal(status, expected);
    assert.deepEqual(calls, []);
    assert.doesNotMatch(logs, /untrusted text/);
  });
}

test('skips invalid lines and files outside the diff without logging paths', t => {
  const { posts, logs } = fixture(t, { findings: [
    { ...finding, file: 'outside\n::error::untrusted text' },
    { ...finding, file: '__proto__' },
    { ...finding, line: 0 },
    { ...finding, line: '10' },
  ] });
  assert.deepEqual(posts, []);
  assert.doesNotMatch(logs, /untrusted text|outside|__proto__/);
});

test('keeps model text out of logs and CLI arguments and escapes mentions and images', t => {
  const { payload, calls, logs } = fixture(t, {
    findings: [{ ...finding, description: '@someone\n::error::malicious ![img](https://example.org)' }],
  });
  assert.doesNotMatch(logs, /malicious/);
  assert.ok(calls.every(call => !call.args.join(' ').includes('malicious')));
  assert.doesNotMatch(payload.comments[0].body, /@someone|\n::error::|!\[img\]/);
});

test('neutralizes Markdown emphasis and automatic links across model fields', t => {
  const { payload } = fixture(t, { findings: [{
    ...finding, description: '__highlight__ https://example.org',
    recommendation: 'HTTP://example.org or www.example.org or FTP://example.org',
  }] });
  const { body } = payload.comments[0];
  assert.ok(body.includes('\\_\\_highlight\\_\\_'));
  assert.doesNotMatch(body, /(?:https?|ftp):\/\/|www\./i);
  assert.ok(body.includes('example.org'));
});

const existingComment = {
  path: 'test.py', line: 10, commit_id: 'abc123', user: { type: 'Bot', login: 'github-actions[bot]' },
  body: '🤖 **Security Issue: Unsafe deserialization**\n\n**Severity:** HIGH\n**Category:** security\\_issue\n**Tool:** Soteria Agent\n',
};

test('checks all pages for duplicate Soteria comments on this commit', t => {
  const existing = [...Array(100).fill({ user: { type: 'User' } }), existingComment];
  const { status, posts, calls } = fixture(t, { existing });
  assert.equal(status, 0);
  assert.equal(calls.at(-1).args[1], `${pull}/comments?per_page=100&page=2`);
  assert.deepEqual(posts, []);
});

test('a prior head or a different bot review cannot suppress new findings', t => {
  const { posts } = fixture(t, { existing: [
    { ...existingComment, original_commit_id: 'oldsha' },
    { ...existingComment, commit_id: 'oldsha' },
    { ...existingComment, body: '🤖 **Security Issue: Unsafe deserialization**' },
    { ...existingComment, user: { type: 'User' } },
  ] });
  assert.equal(posts.length, 1);
});

test('retries publish only missing comments and collapse duplicates in a single run', t => {
  const extra = { ...finding, line: 11 };
  const { payload } = fixture(t, { findings: [finding, extra, extra], existing: [existingComment] });
  assert.deepEqual(payload.comments.map(comment => comment.line), [11]);
});

test('recognizes multiple matching comments by a personal token with one identity lookup', t => {
  const user = { type: 'User', id: 555 };
  const { calls, posts, status } = fixture(t, {
    findings: [finding, { ...finding, line: 11 }],
    existing: [{ ...existingComment, user }, { ...existingComment, line: 11, user }],
  });
  assert.equal(status, 0);
  assert.deepEqual(posts, []);
  assert.equal(calls.filter(call => call.request === '/user').length, 1);
});

test('identical text from another user or bot cannot suppress a review', t => {
  const { posts } = fixture(t, { existing: [
    { ...existingComment, user: { type: 'User', id: 999 } },
    { ...existingComment, user: { type: 'Bot', login: 'someone-else[bot]', id: 888 } },
  ] });
  assert.equal(posts.length, 1);
});

test('an unavailable identity lookup cannot suppress a review by matching unknown users', t => {
  const { posts, status } = fixture(t, {
    fail: request => request === '/user',
    existing: [{ ...existingComment, user: { type: 'User', id: 555 } }],
  });
  assert.equal(status, 0);
  assert.equal(posts.length, 1);
});

test('adds reactions after creating a review, tolerating reaction failures', t => {
  const { status, posts } = fixture(t, {
    review: { id: 17 }, reviewComments: [{ id: 42 }], fail: path => path.endsWith('/reactions'),
  });
  assert.equal(status, 0);
  assert.deepEqual(posts.slice(1).map(post => post.data.content), ['+1', '-1']);
  assert.equal(posts[1].request, '/repos/owner/repo/pulls/comments/42/reactions');
});

test('falls back to individual comments bound to the same commit', t => {
  const { status, posts } = fixture(t, { fail: path => path.endsWith('/reviews') });
  assert.equal(status, 0);
  assert.equal(posts[1].request, `${pull}/comments`);
  assert.deepEqual(posts[1].data, { ...posts[0].data.comments[0], commit_id: 'abc123' });
  assert.deepEqual(posts.slice(2).map(post => post.data.content), ['+1', '-1']);
});

test('tries all fallback comments and reports partial failure without logging API output', t => {
  const { status, posts, logs } = fixture(t, {
    findings: [finding, { ...finding, line: 20 }],
    fail: (path, method, data) => path.endsWith('/reviews') || data?.line === 10,
  });
  assert.equal(status, 1);
  assert.equal(posts[2].data.line, 20);
  assert.doesNotMatch(logs, /untrusted text|test.py/);
});

test('an API failure during file discovery stops the review without logging raw stderr', t => {
  const { status, posts, logs } = fixture(t, { fail: () => true });
  assert.equal(status, 1);
  assert.deepEqual(posts, []);
  assert.doesNotMatch(logs, /untrusted text/);
});

test('bounds every gh subprocess and avoids duplicate posts after an ambiguous timeout', t => {
  const { status, calls, posts } = fixture(t, { timeoutAt: `${pull}/reviews` });
  assert.equal(status, 1);
  assert.equal(posts.length, 1);
  for (const { timeout, killSignal } of calls) {
    assert.ok(timeout > 0 && timeout <= 60_000);
    assert.equal(killSignal, 'SIGKILL');
  }
});

test('uses the original side for a deletion at the same line number', t => {
  const { status, payload } = fixture(t, {findings: [finding, { ...finding, side: 'LEFT' }]});
  assert.equal(status, 0);
  assert.deepEqual(payload.comments.map(c => c.side), ['RIGHT', 'LEFT']);
});
