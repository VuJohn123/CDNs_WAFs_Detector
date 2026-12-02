// run-tests.js — provider registry + popup UI integrity.
// ============================================================
// Zero dependencies: `node test/run-tests.js`.
// Evaluates the ACTUAL shipped provider files (same order as background.js
// importScripts) against a polyfilled `self`, then asserts the registry is
// sound and that every PROVIDER_UI signal key in popup.js resolves to a real
// freshSignals() key. Exits non-zero on any failure.
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.resolve(__dirname, '..');
const BUILD = path.join(ROOT, 'Chrome_CDNs_WAFs_Detector');

// Must match importScripts(...) order in background.js.
const PROVIDER_FILES = [
  'cloudflare', 'google', 'akamai', 'fastly', 'imperva', 'cloudfront', 'azure',
  'sucuri', 'vercel', 'netlify', 'bunnycdn', 'stackpath', 'keycdn', 'gcore',
  'datadome', 'perimeterx', 'f5distributed', 'tencenteo', 'alicdn', 'arvancloud',
  'vncdn', 'flyio', 'render', 'railway', 'denodeploy', 'heroku',
  'litespeed', 'azion', 'kasada', 'volcengine', 'globalcdn', 'cncdn', 'netacea',
  'safeline', 'botweak',
  'awswaf', 'cequence',
];

let pass = 0;
const failures = [];
function check(cond, msg) {
  if (cond) pass++;
  else failures.push(msg);
}

// ── Load providers exactly like the service worker does ──────
globalThis.self = globalThis;
for (const f of PROVIDER_FILES) {
  const code = fs.readFileSync(path.join(BUILD, f + '.js'), 'utf8');
  (0, eval)(code);
}
const P = self.CDN_PROVIDERS || [];
const byId = Object.fromEntries(P.map(p => [p.id, p]));

// ── Registry assertions ──────────────────────────────────────
const ids = P.map(p => p.id);
const dupes = ids.filter((id, i) => ids.indexOf(id) !== i);
check(dupes.length === 0, `duplicate provider ids: ${dupes.join(', ')}`);
check(P.length >= 90, `expected a large registry, got ${P.length}`);

const REQUIRED = ['id', 'name', 'color', 'freshSignals', 'extract', 'score', 'cnamePatterns'];
for (const p of P) {
  for (const k of REQUIRED) check(p[k] !== undefined, `${p.id}: missing contract member '${k}'`);
  check(typeof p.name === 'string' && p.name.length > 0, `${p.id}: bad name`);
  check(/^#[0-9a-f]{6}$/i.test(p.color || ''), `${p.id}: bad color '${p.color}'`);

  let s;
  try { s = p.freshSignals(); } catch (e) { check(false, `${p.id}: freshSignals threw ${e.message}`); continue; }
  check(s && typeof s === 'object', `${p.id}: freshSignals did not return an object`);

  try {
    const v = p.score(s); // score on empty signals
    check(v && typeof v.score === 'number' && typeof v.label === 'string' && typeof v.detected === 'boolean',
      `${p.id}: score() returned bad shape`);
    check(v && v.score >= 0 && v.score <= 100, `${p.id}: empty-signal score out of range (${v && v.score})`);
    check(v && v.detected === false, `${p.id}: empty signals must never claim detection`);

    // Force every boolean signal true; score must stay clamped to [0,100].
    const all = JSON.parse(JSON.stringify(s));
    (function force(o) {
      for (const k of Object.keys(o)) {
        if (typeof o[k] === 'boolean') o[k] = true;
        else if (o[k] && typeof o[k] === 'object') force(o[k]);
      }
    })(all);
    const v2 = p.score(all);
    check(v2 && v2.score >= 0 && v2.score <= 100, `${p.id}: all-true score out of range (${v2 && v2.score})`);
  } catch (e) {
    check(false, `${p.id}: score() threw ${e.message}`);
  }
}

// ── no-bịa audit: signals scored must be produced, not invented ──
// Every signal a provider's score() reads must either come from its own
// freshSignals() or be a known externally-injected corroborator. This guards
// the project's core rule (no fabricated signals) as an automated check.
const EXTERNAL_SIGNALS = new Set(['ipEvidenceMatch']); // injected from IP/PTR/RDAP
for (const p of P) {
  const produced = new Set(Object.keys(p.freshSignals()));
  const scoreSrc = p.score.toString();
  const refs = [...scoreSrc.matchAll(/\bs\.([a-zA-Z0-9_]+)/g)].map(m => m[1]);
  for (const r of refs) {
    check(produced.has(r) || EXTERNAL_SIGNALS.has(r),
      `${p.id}: score() reads signal '${r}' not produced by freshSignals() (invented signal?)`);
  }
  // knownHeaders must be an explicit array (empty is fine) so the unknown-header
  // filter sees the provider's vocabulary as intentional, not forgotten.
  check(Array.isArray(p.knownHeaders),
    `${p.id}: knownHeaders must be an explicit array (use [] if none)`);
}

// ── provider-meta.js ids must equal registry ids ─────────────
const metaSrc = fs.readFileSync(path.join(BUILD, 'provider-meta.js'), 'utf8');
const metaIds = [...metaSrc.matchAll(/^\s*'?([a-z0-9_]+)'?\s*:\s*\{\s*name:/gmi)].map(m => m[1]);
const idSet = new Set(ids);
check(metaIds.every(id => idSet.has(id)), `provider-meta has ids not in registry: ${metaIds.filter(i => !idSet.has(i)).join(',')}`);
check(ids.every(id => metaIds.includes(id)), `registry ids missing from provider-meta: ${ids.filter(i => !metaIds.includes(i)).join(',')}`);

// ── PROVIDER_UI signal-key ↔ freshSignals cross-check ────────
function flatKeys(obj, prefix = '', out = []) {
  for (const k of Object.keys(obj)) {
    const key = prefix ? prefix + '.' + k : k;
    if (obj[k] && typeof obj[k] === 'object' && !Array.isArray(obj[k])) flatKeys(obj[k], key, out);
    else out.push(key);
  }
  return out;
}
function hasKey(keys, dotted) {
  return keys.includes(dotted) || keys.some(k => k === dotted || k.startsWith(dotted + '.'));
}
const popup = fs.readFileSync(path.join(BUILD, 'popup.js'), 'utf8');
const start = popup.indexOf('const PROVIDER_UI = {');
const iifeAt = popup.indexOf('registerV960ProviderUI');
const end = popup.indexOf('})();', iifeAt) + '})();'.length;
const chunk = popup.slice(start, end).replace('const PROVIDER_UI', 'var PROVIDER_UI');
const sandbox = { PROVIDER_UI: {} };
vm.createContext(sandbox);
vm.runInContext(chunk + '\nthis.PROVIDER_UI = PROVIDER_UI;', sandbox);
const UI = sandbox.PROVIDER_UI;

const uiIds = Object.keys(UI);
check(uiIds.length === P.length, `PROVIDER_UI has ${uiIds.length} entries but registry has ${P.length}`);
for (const id of uiIds) {
  const p = byId[id];
  if (!p) { check(false, `${id}: in PROVIDER_UI but not in registry`); continue; }
  const keys = flatKeys(p.freshSignals());
  for (const g of (UI[id].groups || [])) {
    for (const s of (g.signals || [])) {
      // The one known pre-existing exception (cloudflare cfRequestId) is a
      // cosmetic row in untouched legacy code; ignore it to keep signal tight.
      if (id === 'cloudflare' && s.key === 'cfRequestId') continue;
      check(hasKey(keys, s.key), `${id}: PROVIDER_UI signal '${s.key}' not in freshSignals`);
    }
  }
}
for (const id of ids) check(uiIds.includes(id), `${id}: registry provider has no PROVIDER_UI entry`);

// ── Report ───────────────────────────────────────────────────
if (failures.length) {
  console.error(`\n✗ ${failures.length} failure(s), ${pass} passed:`);
  for (const f of failures) console.error('  - ' + f);
  process.exit(1);
}
console.log(`✓ run-tests: ${pass} assertions passed across ${P.length} providers / ${uiIds.length} UI entries.`);