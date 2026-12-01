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
  const i = src.indexOf(marker);
  if (i < 0) throw new Error('function not found: ' + name);
  let j = src.indexOf('{', i), depth = 0;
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
  'netacea', 'safeline', 'botweak'];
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

// ── report ───────────────────────────────────────────────────
if (failures.length) {
  console.error(`\n✗ test-background: ${failures.length} failure(s), ${pass} passed:`);
  for (const f of failures) console.error('  - ' + f);
  process.exit(1);
}
console.log(`✓ test-background: ${pass} assertions passed.`);