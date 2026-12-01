// test-worker.js — unit + integration tests for the crowd-signatures Worker.
// ============================================================
// Zero dependencies: `node test/test-worker.js` (needs Node 18+ for the global
// Web APIs: Request/Response/Headers/URL, which the Worker also uses).
//
// The worker is an ES module (`export default { ... }`). We load it by rewriting
// that single line to a global assignment and evaluating the rest, then drive it
// through its real fetch() handler against an in-memory KV mock.
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const SRC = fs.readFileSync(path.join(ROOT, 'Chrome_CDNs_WAFs_Detector', 'worker', 'crowd-signatures-worker.js'), 'utf8');

let pass = 0;
const failures = [];
function check(cond, msg) { if (cond) pass++; else failures.push(msg); }

// ── load worker, exposing its internals + default export ─────
const instrumented = SRC
  .replace('export default {', 'globalThis.__worker = {')
  + '\n;globalThis.__internals = { timingSafeEqual, rateLimited, checkAuth, MAX_BODY_BYTES };';
// Provide the Web globals the module expects (Node 18+ has them natively).
(0, eval)(instrumented);
const worker = globalThis.__worker;
const I = globalThis.__internals;

// ── timingSafeEqual ──────────────────────────────────────────
check(I.timingSafeEqual('secret', 'secret') === true, 'timingSafeEqual identical');
check(I.timingSafeEqual('secret', 'secreT') === false, 'timingSafeEqual differs by case');
check(I.timingSafeEqual('secret', 'sec') === false, 'timingSafeEqual different length');
check(I.timingSafeEqual('', '') === true, 'timingSafeEqual empty==empty');
check(I.timingSafeEqual('abc', '') === false, 'timingSafeEqual vs empty');

// ── checkAuth ────────────────────────────────────────────────
const mkReq = (url, opts) => new Request(url, opts);
check(I.checkAuth(mkReq('http://x/'), {}) === true, 'no AUTH_TOKEN => open');
check(I.checkAuth(mkReq('http://x/'), { AUTH_TOKEN: 't' }) === false, 'token set, none supplied => blocked');
check(I.checkAuth(mkReq('http://x/', { headers: { Authorization: 'Bearer t' } }), { AUTH_TOKEN: 't' }) === true, 'correct bearer');
check(I.checkAuth(mkReq('http://x/', { headers: { Authorization: 'Bearer nope' } }), { AUTH_TOKEN: 't' }) === false, 'wrong bearer');
check(I.checkAuth(mkReq('http://x/?token=t'), { AUTH_TOKEN: 't' }) === true, 'correct query token');
check(I.checkAuth(mkReq('http://x/?token=nope'), { AUTH_TOKEN: 't' }) === false, 'wrong query token');

// ── rateLimited ──────────────────────────────────────────────
const ip = '203.0.113.7';
let limited = false;
for (let i = 0; i < 31; i++) limited = I.rateLimited(ip);
check(limited === true, 'rateLimited trips after the window cap');
check(I.rateLimited('198.51.100.2') === false, 'a fresh IP is not limited');

// ── in-memory KV mock ────────────────────────────────────────
function makeEnv(extra) {
  const m = new Map();
  return Object.assign({
    REPORTS: {
      async list() { return { keys: [...m.keys()].map(name => ({ name })) }; },
      async get(k) { return m.has(k) ? m.get(k) : null; },
      async put(k, v) { m.set(k, v); },
    },
  }, extra || {});
}

async function call(method, url, env, opts) {
  const req = new Request(url, Object.assign({ method }, opts || {}));
  return worker.fetch(req, env);
}

(async () => {
  // OPTIONS preflight always succeeds, even with auth set.
  {
    const res = await call('OPTIONS', 'http://x/report', makeEnv({ AUTH_TOKEN: 't' }));
    check(res.status === 204, 'OPTIONS => 204');
    check(res.headers.get('Access-Control-Allow-Origin') === '*', 'OPTIONS has CORS');
    check(res.headers.get('Cache-Control') === 'no-store', 'responses are no-store');
  }

  // Auth gate blocks a protected route when token set and absent.
  {
    const res = await call('GET', 'http://x/reports?provider=cloudflare', makeEnv({ AUTH_TOKEN: 't' }));
    check(res.status === 401, 'protected route without token => 401');
  }

  // POST /report happy path stores a report.
  {
    const env = makeEnv();
    const body = JSON.stringify({ providerId: 'cloudflare', unknownHeaderNames: ['x-foo'], domain: 'Example.COM' });
    const res = await call('POST', 'http://x/report', env, { body, headers: { 'Content-Type': 'application/json' } });
    check(res.status === 200, 'valid report => 200');
    const stored = JSON.parse(await env.REPORTS.get('provider:cloudflare'));
    check(Array.isArray(stored) && stored.length === 1, 'report persisted');
    check(stored[0].domain === 'example.com', 'domain normalized to lowercase');
    check(stored[0].notes.includes('x-foo'), 'note captured');
  }

  // POST /report validation failures.
  {
    const env = makeEnv();
    let res = await call('POST', 'http://x/report', env, { body: JSON.stringify({ notes: ['x'] }) });
    check(res.status === 400, 'missing providerId => 400');
    res = await call('POST', 'http://x/report', env, { body: JSON.stringify({ providerId: 'x' }) });
    check(res.status === 400, 'empty report => 400');
    res = await call('POST', 'http://x/report', env, { body: '{not json' });
    check(res.status === 400, 'invalid JSON => 400');
  }

  // POST /report size guard.
  {
    const env = makeEnv();
    const big = 'x'.repeat(I.MAX_BODY_BYTES + 10);
    const res = await call('POST', 'http://x/report', env, { body: big });
    check(res.status === 413, 'oversized body => 413');
  }

  // GET /reports returns the stored array.
  {
    const env = makeEnv();
    await call('POST', 'http://x/report', env, { body: JSON.stringify({ providerId: 'akamai', notes: ['x-akamai'] }) });
    const res = await call('GET', 'http://x/reports?provider=akamai', env);
    check(res.status === 200, 'GET /reports => 200');
    const arr = await res.json();
    check(Array.isArray(arr) && arr.length === 1, 'GET /reports returns stored report');
    const missing = await call('GET', 'http://x/reports', env);
    check(missing.status === 400, 'GET /reports without provider => 400');
  }

  // GET / dashboard renders provider + is no-store.
  {
    const env = makeEnv();
    await call('POST', 'http://x/report', env, { body: JSON.stringify({ providerId: 'fastly', notes: ['x-served-by'] }) });
    const res = await call('GET', 'http://x/', env);
    check(res.status === 200, 'dashboard => 200');
    check(res.headers.get('Cache-Control') === 'no-store', 'dashboard no-store');
    const html = await res.text();
    check(html.includes('fastly'), 'dashboard lists the provider');
    check(html.includes('x-served-by'), 'dashboard shows the note');
  }

  // Unknown route => 404.
  {
    const res = await call('GET', 'http://x/nope', makeEnv());
    check(res.status === 404, 'unknown route => 404');
  }

  // ── report ─────────────────────────────────────────────────
  if (failures.length) {
    console.error(`\n✗ test-worker: ${failures.length} failure(s), ${pass} passed:`);
    for (const f of failures) console.error('  - ' + f);
    process.exit(1);
  }
  console.log(`✓ test-worker: ${pass} assertions passed.`);
})();