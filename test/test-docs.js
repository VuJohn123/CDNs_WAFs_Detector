// test-docs.js — guard against stale/misleading documentation.
// ============================================================
// Zero dependencies: `node test/test-docs.js`.
// The "stale worker README / stale no-auth comment" bug recurred across
// releases, so this test pins the claims that must stay true and forbids the
// phrases that were historically wrong. If product behavior changes, this test
// forces the docs to change with it.
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const BUILD = 'Chrome_CDNs_WAFs_Detector';

let pass = 0;
const failures = [];
function check(cond, msg) { if (cond) pass++; else failures.push(msg); }
function read(rel) { return fs.readFileSync(path.join(ROOT, rel), 'utf8'); }

// ── worker READMEs must document AUTH_TOKEN and the opt-in default ──
const workerReadmes = ['worker-README.md', `${BUILD}/worker/README.md`];
for (const rel of workerReadmes) {
  const p = path.join(ROOT, rel);
  if (!fs.existsSync(p)) { check(false, `${rel}: missing`); continue; }
  const src = fs.readFileSync(p, 'utf8');
  check(/AUTH_TOKEN/.test(src), `${rel}: must document AUTH_TOKEN`);
  // Reporting is OFF by default — the docs must say so.
  check(/\boff\b/i.test(src) && /default/i.test(src), `${rel}: must state reporting is off by default`);
}

// ── phrases that were historically FALSE and must never reappear ──
// (Each of these contradicted actual behavior at some point.)
const FORBIDDEN = [
  'no authentication',
  'never your domain',
  'no domain, no ip',
  'no per-scan data is ever sent',
];
for (const rel of workerReadmes) {
  const p = path.join(ROOT, rel);
  if (!fs.existsSync(p)) continue;
  const src = fs.readFileSync(p, 'utf8').toLowerCase();
  for (const bad of FORBIDDEN) {
    check(!src.includes(bad), `${rel}: must NOT contain stale claim "${bad}"`);
  }
}

// ── source comments must not claim the endpoints are unauthenticated ──
for (const rel of [`${BUILD}/background.js`, `${BUILD}/popup.js`]) {
  const src = read(rel).toLowerCase();
  check(!src.includes('no authentication'), `${rel}: stale "no authentication" comment`);
  check(!src.includes('have no auth'), `${rel}: stale "have no auth" comment`);
}

// ── report ───────────────────────────────────────────────────
if (failures.length) {
  console.error(`\n✗ test-docs: ${failures.length} failure(s), ${pass} passed:`);
  for (const f of failures) console.error('  - ' + f);
  process.exit(1);
}
console.log(`✓ test-docs: ${pass} assertions passed.`);