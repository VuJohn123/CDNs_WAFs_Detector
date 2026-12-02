// test-background.js — unit tests for background.js pure logic.
// ============================================================
// Zero dependencies: `node test/test-background.js`.
// background.js is a service-worker script (top-level chrome.* / importScripts),
// so instead of executing the whole file we surgically extract the specific
// pure functions/consts we want to test (by brace/paren matching) and run them
// in a sandbox with the real provider registry attached.
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.resolve(__dirname, '..');
const BUILD = path.join(ROOT, 'Chrome_CDNs_WAFs_Detector');
const src = fs.readFileSync(path.join(BUILD, 'background.js'), 'utf8');

let pass = 0;
const failures = [];
function check(cond, msg) { if (cond) pass++; else failures.push(msg); }

// ── extractors ───────────────────────────────────────────────
function grabFunction(name) {
  const marker = 'function ' + name;
  const at = src.indexOf(marker);
  if (at < 0) throw new Error('function not found: ' + name);
  // Preserve a leading `async ` so extracted async functions stay awaitable.
  const i = src.slice(Math.max(0, at - 6), at) === 'async ' ? at - 6 : at;
  let j = src.indexOf('{', at), depth = 0;
  for (let k = j; k < src.length; k++) {
    const c = src[k];
    if (c === '{') depth++;
    else if (c === '}') { depth--; if (depth === 0) return src.slice(i, k + 1); }
  }
  throw new Error('unbalanced braces for ' + name);
}
function grabSetConst(name) {
  const marker = 'const ' + name;
  const i = src.indexOf(marker);
  if (i < 0) throw new Error('const not found: ' + name);
  const end = src.indexOf(']);', i);
  if (end < 0) throw new Error('Set terminator not found for ' + name);
  return src.slice(i, end + 3);
}
function grabScalarConst(name) {
  const marker = 'const ' + name;
  const i = src.indexOf(marker);
  if (i < 0) throw new Error('const not found: ' + name);
  const end = src.indexOf(';', i);
  return src.slice(i, end + 1);
}

// ── load providers (for computeRulesHash / findUnknownHeaders) ─
globalThis.self = globalThis;
const PROVIDER_FILES = ['cloudflare', 'google', 'akamai', 'fastly', 'imperva',
  'cloudfront', 'azure', 'sucuri', 'vercel', 'netlify', 'bunnycdn', 'stackpath',
  'keycdn', 'gcore', 'datadome', 'perimeterx', 'f5distributed', 'tencenteo',
  'alicdn', 'arvancloud', 'vncdn', 'flyio', 'render', 'railway', 'denodeploy',
  'heroku', 'litespeed', 'azion', 'kasada', 'volcengine', 'globalcdn', 'cncdn',
  'netacea', 'safeline', 'botweak', 'awswaf', 'cequence'];
for (const f of PROVIDER_FILES) (0, eval)(fs.readFileSync(path.join(BUILD, f + '.js'), 'utf8'));
const providers = self.CDN_PROVIDERS || [];

// ── assemble a runnable script from the extracted pieces ─────
const script = [
  grabSetConst('MULTI_PART_SUFFIXES'),
  grabFunction('apexOf'),
  grabFunction('isValidScanDomain'),
  grabFunction('compareVersions'),
  grabScalarConst('ENGINE_VERSION'),
  grabFunction('computeRulesHash'),
  grabSetConst('STANDARD_HTTP_HEADERS'),
  'let KNOWN_PROVIDER_HEADERS_CACHE = null;',
  grabFunction('buildKnownProviderHeaders'),
  grabFunction('findUnknownHeaders'),
  'this.__api = { apexOf, isValidScanDomain, compareVersions, computeRulesHash, buildKnownProviderHeaders, findUnknownHeaders, STANDARD_HTTP_HEADERS };',
].join('\n');

const ctx = { self: { CDN_PROVIDERS: providers } };
vm.createContext(ctx);
vm.runInContext(script, ctx);
const A = ctx.__api;

// ── apexOf ───────────────────────────────────────────────────
check(A.apexOf('example.com') === 'example.com', 'apexOf example.com');
check(A.apexOf('www.example.com') === 'example.com', 'apexOf www.example.com');
check(A.apexOf('a.b.example.co.uk') === 'example.co.uk', 'apexOf multi-part co.uk');
check(A.apexOf('example.co.uk') === 'example.co.uk', 'apexOf bare co.uk (2 parts)');
check(A.apexOf('foo.bar.example.com.au') === 'example.com.au', 'apexOf multi-part com.au');
check(A.apexOf('x.y.z.example.com') === 'example.com', 'apexOf normal 3-level');
check(A.apexOf('localhost') === 'localhost', 'apexOf single label');

// ── isValidScanDomain ────────────────────────────────────────
check(A.isValidScanDomain('example.com') === true, 'valid example.com');
check(A.isValidScanDomain('sub.example.co.uk') === true, 'valid multi-part');
check(A.isValidScanDomain('http://example.com') === false, 'reject scheme');
check(A.isValidScanDomain('example.com/path') === false, 'reject path');
check(A.isValidScanDomain('user@example.com') === false, 'reject @');
check(A.isValidScanDomain('a') === false, 'reject too short');
check(A.isValidScanDomain('') === false, 'reject empty');
check(A.isValidScanDomain('example.c') === false, 'reject 1-char tld');
check(A.isValidScanDomain('-example.com') === false, 'reject leading hyphen');
check(A.isValidScanDomain('x'.repeat(300) + '.com') === false, 'reject over-length');

// ── compareVersions ──────────────────────────────────────────
check(A.compareVersions('9.5.10', '9.5.9') > 0, '9.5.10 > 9.5.9');
check(A.compareVersions('9.5.9', '9.5.10') < 0, '9.5.9 < 9.5.10');
check(A.compareVersions('9.5.20', '9.5.20') === 0, 'equal versions');
check(A.compareVersions('9.6.0', '9.5.21') > 0, 'minor bump compares');
check(A.compareVersions('10.0.0', '9.9.9') > 0, 'major compares');

// ── computeRulesHash ─────────────────────────────────────────
const h1 = A.computeRulesHash();
check(typeof h1 === 'string' && h1.length > 0, 'rules hash is non-empty string');
check(A.computeRulesHash() === h1, 'rules hash deterministic');

// ── STANDARD_HTTP_HEADERS / buildKnownProviderHeaders ────────
const known = A.buildKnownProviderHeaders();
// NOTE: the Set is constructed inside the vm realm, so cross-realm
// `instanceof Set` is false — assert structurally instead.
check(known && typeof known.has === 'function' && typeof known.add === 'function',
  'known headers is a Set-like');
check(known.has('date'), 'known set includes date');
check(known.has('cf-ray'), 'known set includes provider header cf-ray');

// ── findUnknownHeaders ───────────────────────────────────────
check(A.findUnknownHeaders(['date', 'content-type'], ['cloudflare']).length === 0,
  'standard headers are not unknown');
const unk = A.findUnknownHeaders(['x-totally-made-up-header'], ['cloudflare']);
check(unk.length === 1 && unk[0] === 'x-totally-made-up-header', 'custom header flagged unknown');
check(A.findUnknownHeaders(['x-anything'], []).length === 0, 'no providers => no unknown headers');
check(A.findUnknownHeaders(['cf-ray'], ['cloudflare']).length === 0, 'provider-known header excluded');

// ── service-worker lifecycle (2026 MV3 guidance) ─────────────
// No sub-30s alarms: Chrome 120+ clamps alarms to a 30 s minimum, so a
// shorter "keep-alive" period is a silent no-op and an anti-pattern.
{
  const periods = [...src.matchAll(/periodInMinutes:\s*([0-9.]+)/g)].map(m => parseFloat(m[1]));
  check(periods.length > 0, 'background.js declares at least one alarm period');
  check(periods.every(p => p >= 0.5),
    `all numeric alarm periods must be >= 0.5 min (30 s Chrome floor); found: ${periods.join(', ')}`);
  check(!/KEEPALIVE_ALARM/.test(src), 'no keep-alive alarm (let the SW sleep)');
}
// Offscreen warm-up must be lazy (triggered from performScan), never a
// bare top-level call that keeps a hidden page alive all session.
{
  const topLevelCall = /^\s*ensureOffscreenDocument\(\);\s*$/m.test(src);
  check(!topLevelCall, 'ensureOffscreenDocument() must not be called unconditionally at top level');
  const ps = grabFunction('performScan');
  check(/ensureOffscreenDocument\(\)/.test(ps), 'performScan triggers the lazy offscreen warm-up');
}

// ── crowd-report gating (privacy + honest write results) ─────
// Extract fetchCrowdReports / maybeSubmitCrowdReport with their collaborators
// stubbed, to prove: (a) the read-back makes NO network call when reporting is
// disabled, and (b) writes return a real {sent,reason} instead of fake success.
const crowdScript = [
  'let CROWD_REPORTS_CACHE_MS = 600000;',
  'let _crowdReportsCache = new Map();',
  grabFunction('crowdReportsBaseUrl'),
  grabFunction('fetchCrowdReports'),
  grabFunction('maybeSubmitCrowdReport'),
  'this.__crowd = { fetchCrowdReports, maybeSubmitCrowdReport, crowdReportsBaseUrl };',
].join('\n');

function makeCrowdSandbox(settings, fetchImpl) {
  const ctx = {
    getSettings: async () => settings,
    fetchWithRetry: async (...a) => { ctx.__fetchCalls.push(a); return fetchImpl(...a); },
    fetchT: async (...a) => { ctx.__fetchCalls.push(a); return fetchImpl(...a); },
    ENGINE_VERSION: 3,
    __fetchCalls: [],
    Map, Date, JSON, encodeURIComponent, String, Array,
  };
  vm.createContext(ctx);
  vm.runInContext(crowdScript, ctx);
  return ctx;
}

(async () => {
  // (a) read-back is gated on crowdReportEnabled — endpoint is pre-filled, so
  //     without the enabled check this would leak the user's IP + provider.
  {
    const off = makeCrowdSandbox(
      { crowdReportEnabled: false, crowdReportEndpoint: 'https://w.example/report', crowdReportToken: '' },
      () => ({ ok: true, json: async () => [] })
    );
    const list = await off.__crowd.fetchCrowdReports('cloudflare');
    check(Array.isArray(list) && list.length === 0, 'disabled: read-back returns []');
    check(off.__fetchCalls.length === 0, 'disabled: read-back makes NO network call');
  }
  {
    const on = makeCrowdSandbox(
      { crowdReportEnabled: true, crowdReportEndpoint: 'https://w.example/report', crowdReportToken: 't' },
      () => ({ ok: true, json: async () => [{ notes: ['x'] }] })
    );
    const list = await on.__crowd.fetchCrowdReports('cloudflare');
    check(on.__fetchCalls.length === 1, 'enabled: read-back does call the Worker');
    check(list.length === 1, 'enabled: read-back returns the reports');
    // base URL strips the /report suffix to reach the /reports sibling route
    check(on.__fetchCalls[0][0] === 'https://w.example/reports?provider=cloudflare',
      'read-back targets the /reports sibling route');
  }

  // (b) writes report the real outcome, not unconditional success.
  {
    const disabled = makeCrowdSandbox(
      { crowdReportEnabled: false, crowdReportEndpoint: 'https://w.example/report', crowdReportToken: '' }, () => ({})
    );
    const r1 = await disabled.__crowd.maybeSubmitCrowdReport('cloudflare', ['x'], 'a.com');
    check(r1.sent === false && r1.reason === 'disabled', 'write disabled => {sent:false,reason:disabled}');
    check(disabled.__fetchCalls.length === 0, 'write disabled => no network call');

    const okSandbox = makeCrowdSandbox(
      { crowdReportEnabled: true, crowdReportEndpoint: 'https://w.example/report', crowdReportToken: '' },
      () => ({ ok: true, status: 200 })
    );
    const r2 = await okSandbox.__crowd.maybeSubmitCrowdReport('cloudflare', ['x'], 'a.com');
    check(r2.sent === true, 'write ok => {sent:true}');

    const httpFail = makeCrowdSandbox(
      { crowdReportEnabled: true, crowdReportEndpoint: 'https://w.example/report', crowdReportToken: '' },
      () => ({ ok: false, status: 429 })
    );
    const r3 = await httpFail.__crowd.maybeSubmitCrowdReport('cloudflare', ['x'], 'a.com');
    check(r3.sent === false && r3.reason === 'http-429', 'write HTTP fail => reason http-429');

    const netFail = makeCrowdSandbox(
      { crowdReportEnabled: true, crowdReportEndpoint: 'https://w.example/report', crowdReportToken: '' },
      () => { throw new Error('boom'); }
    );
    const r4 = await netFail.__crowd.maybeSubmitCrowdReport('cloudflare', ['x'], 'a.com');
    check(r4.sent === false && r4.reason === 'network', 'write network error => reason network');

    const empty = makeCrowdSandbox(
      { crowdReportEnabled: true, crowdReportEndpoint: 'https://w.example/report', crowdReportToken: '' }, () => ({})
    );
    const r5 = await empty.__crowd.maybeSubmitCrowdReport('cloudflare', [], 'a.com');
    check(r5.sent === false && r5.reason === 'nothing-to-report', 'empty notes => nothing-to-report');
  }

  // ── report ─────────────────────────────────────────────────
  if (failures.length) {
    console.error(`\n✗ test-background: ${failures.length} failure(s), ${pass} passed:`);
    for (const f of failures) console.error('  - ' + f);
    process.exit(1);
  }
  console.log(`✓ test-background: ${pass} assertions passed.`);
})();