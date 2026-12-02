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
  + '\n;globalThis.__internals = { timingSafeEqual, rateLimited, nativeRateLimited, ipOf, checkAuth, MAX_BODY_BYTES, RATE_LIMIT, _dashboardCache };';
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

let __callSeq = 0;
async function call(method, url, env, opts) {
  // Give each call a unique client IP so the worker's module-global rate
  // limiter (keyed per IP) never carries state between test cases and causes
  // spurious 429s as the suite grows. Callers can still override the header.
  const headers = Object.assign({ 'CF-Connecting-IP': `198.51.100.${(++__callSeq) % 250 + 1}` }, (opts && opts.headers) || {});
  const req = new Request(url, Object.assign({}, opts || {}, { method, headers }));
  return worker.fetch(req, env);
}

(async () => {
  // ── nativeRateLimited (Cloudflare Rate Limiting binding) ─────
  check(await I.nativeRateLimited({}, '1.2.3.4') === false, 'no binding => not limited');
  check(await I.nativeRateLimited({ RATE_LIMITER: { async limit() { return { success: true }; } } }, '1.2.3.4') === false,
    'binding allows => not limited');
  check(await I.nativeRateLimited({ RATE_LIMITER: { async limit() { return { success: false }; } } }, '1.2.3.4') === true,
    'binding blocks => limited');
  check(await I.nativeRateLimited({ RATE_LIMITER: { async limit() { throw new Error('boom'); } } }, '1.2.3.4') === false,
    'binding error => fail-open (not limited)');
  // End-to-end: a blocking binding yields 429 through the real fetch handler.
  {
    const env = makeEnv({ RATE_LIMITER: { async limit() { return { success: false }; } } });
    const res = await call('POST', 'http://x/report', env, { body: JSON.stringify({ providerId: 'cloudflare', notes: ['x'] }) });
    check(res.status === 429, 'blocking binding => 429 through fetch()');
  }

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
    // Transport hardening: no referrer leak (protects ?token=), no MIME sniff,
    // and a strict CSP on the HTML dashboard.
    check(res.headers.get('Referrer-Policy') === 'no-referrer', 'dashboard Referrer-Policy no-referrer');
    check(res.headers.get('X-Content-Type-Options') === 'nosniff', 'dashboard nosniff');
    check(/default-src 'none'/.test(res.headers.get('Content-Security-Policy') || ''), 'dashboard strict CSP');
    const html = await res.text();
    check(html.includes('fastly'), 'dashboard lists the provider');
    check(html.includes('x-served-by'), 'dashboard shows the note');
  }

  // Unknown route => 404.
  {
    const res = await call('GET', 'http://x/nope', makeEnv());
    check(res.status === 404, 'unknown route => 404');
    // JSON responses carry the same transport-hardening headers.
    check(res.headers.get('Referrer-Policy') === 'no-referrer', 'json Referrer-Policy no-referrer');
    check(res.headers.get('X-Content-Type-Options') === 'nosniff', 'json nosniff');
  }

  // ── regression: malformed / poisoned data must never crash ──
  // (Each of these previously threw an UNHANDLED exception; PRODUCTION.md §1/§4/§9.)
  {
    const env = makeEnv();
    // 1) null / array / scalar JSON bodies => clean 400, no throw.
    for (const bad of ['null', '[1,2]', '5', '"x"', 'true']) {
      const res = await call('POST', 'http://x/report', env, { body: bad });
      check(res.status === 400, `non-object body ${bad} => 400`);
    }
    // 2) valid JSON object missing providerId still => 400.
    const res2 = await call('POST', 'http://x/report', env, { body: JSON.stringify({ notes: ['x'] }) });
    check(res2.status === 400, 'object without providerId => 400');
  }
  {
    // 3) POST when the stored value is a non-array JSON (e.g. {"a":1}) must not
    //    throw — it recovers to a fresh list and still stores the new report.
    const env = makeEnv();
    await env.REPORTS.put('provider:cloudflare', '{"a":1}');
    const res = await call('POST', 'http://x/report', env, { body: JSON.stringify({ providerId: 'cloudflare', notes: ['x'] }) });
    check(res.status === 200, 'non-array stored value => still 200');
    const stored = JSON.parse(await env.REPORTS.get('provider:cloudflare'));
    check(Array.isArray(stored) && stored.length === 1, 'non-array stored value recovered to a list');
  }
  {
    // 4) POST when the stored value is corrupt JSON must not throw either.
    const env = makeEnv();
    await env.REPORTS.put('provider:cloudflare', 'oops{not json');
    const res = await call('POST', 'http://x/report', env, { body: JSON.stringify({ providerId: 'cloudflare', notes: ['x'] }) });
    check(res.status === 200, 'corrupt stored value (POST) => still 200');
  }
  {
    // 5) GET /reports with a corrupt stored value => clean 500 JSON, no throw.
    const env = makeEnv();
    await env.REPORTS.put('provider:cloudflare', 'oops{not json');
    const res = await call('GET', 'http://x/reports?provider=cloudflare', env);
    check(res.status === 500, 'corrupt stored value (GET /reports) => 500');
  }
  {
    // 6) dashboard skips a corrupt provider record but still renders the good
    //    ones, and never leaks the internal error string.
    const env = makeEnv();
    await env.REPORTS.put('provider:good', JSON.stringify([{ notes: ['x-good'], domain: 'a.com' }]));
    await env.REPORTS.put('provider:bad', 'oops{not json');
    const res = await call('GET', 'http://x/', env);
    check(res.status === 200, 'dashboard with one corrupt record => 200');
    const html = await res.text();
    check(html.includes('good'), 'dashboard still shows the good provider');
    check(!/Error:/.test(html), 'dashboard does not leak internal error text');
  }

  // ── DoS hardening: rate limit covers GET, dashboard is cached ──
  {
    // Rate limit now applies to the (amplifying) dashboard GET, not just POST.
    const env = makeEnv();
    const flood = (n) => Promise.all(
      Array.from({ length: n }, () =>
        worker.fetch(new Request('http://x/', { headers: { 'CF-Connecting-IP': '192.0.2.66' } }), env))
    );
    const first = await flood(I.RATE_LIMIT);            // up to the cap: allowed
    check(first.every(r => r.status === 200), 'GET / within limit => 200');
    const over = await worker.fetch(new Request('http://x/', { headers: { 'CF-Connecting-IP': '192.0.2.66' } }), env);
    check(over.status === 429, 'GET / over the per-IP limit => 429');
  }
  {
    // The dashboard render is cached per-isolate: a burst collapses to ONE KV
    // list() + N reads, not one per request.
    let listCalls = 0;
    const m = new Map();
    m.set('provider:cloudflare', JSON.stringify([{ notes: ['x'], domain: 'a.com' }]));
    const env = { REPORTS: {
      async list() { listCalls++; return { keys: [...m.keys()].map(name => ({ name })) }; },
      async get(k) { return m.has(k) ? m.get(k) : null; },
      async put(k, v) { m.set(k, v); },
    } };
    const ip = '192.0.2.77';
    const hit = () => worker.fetch(new Request('http://x/', { headers: { 'CF-Connecting-IP': ip } }), env);
    await hit(); await hit(); await hit();
    check(listCalls === 1, 'dashboard burst triggers only ONE KV list() (cached)');
  }
  {
    // ipOf prefers the trustworthy CF-Connecting-IP over X-Forwarded-For.
    check(I.ipOf(new Request('http://x/', { headers: { 'CF-Connecting-IP': '1.2.3.4', 'X-Forwarded-For': '9.9.9.9' } })) === '1.2.3.4',
      'ipOf prefers CF-Connecting-IP');
    check(I.ipOf(new Request('http://x/', { headers: { 'X-Forwarded-For': '9.9.9.9, 8.8.8.8' } })) === '9.9.9.9',
      'ipOf falls back to first X-Forwarded-For');
    check(I.ipOf(new Request('http://x/')) === 'unknown', 'ipOf => unknown when no header');
  }

  // ── report ─────────────────────────────────────────────────
  if (failures.length) {
    console.error(`\n✗ test-worker: ${failures.length} failure(s), ${pass} passed:`);
    for (const f of failures) console.error('  - ' + f);
    process.exit(1);
  }
  console.log(`✓ test-worker: ${pass} assertions passed.`);
})();