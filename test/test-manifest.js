// test-manifest.js — manifest validity, version single-sourcing, build parity.
// ============================================================
// Zero dependencies: `node test/test-manifest.js`.
// Asserts, for BOTH builds:
//   • manifest.json is valid JSON and a well-formed MV3 manifest
//   • version === package.json version (single source of truth)
//   • every referenced local file (popup, background, sidepanel, icons,
//     default_locale messages) actually exists
//   • CHANGELOG.md carries a "## v<version>" heading
// And, across builds:
//   • Chrome uses background.service_worker; Firefox uses background.scripts
//     + browser_specific_settings.gecko
//   • the two build trees are byte-identical except manifest.json
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const BUILDS = ['Chrome_CDNs_WAFs_Detector', 'FireFox_CDNs_WAFs_Detector'];

let pass = 0;
const failures = [];
function check(cond, msg) { if (cond) pass++; else failures.push(msg); }

const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const VERSION = String(pkg.version || '');
check(/^\d+\.\d+\.\d+$/.test(VERSION), `package.json version "${VERSION}" is not X.Y.Z`);

const manifests = {};

for (const b of BUILDS) {
  const dir = path.join(ROOT, b);
  const mPath = path.join(dir, 'manifest.json');

  // ── valid JSON + MV3 skeleton ──────────────────────────────
  let m;
  try { m = JSON.parse(fs.readFileSync(mPath, 'utf8')); }
  catch (e) { check(false, `${b}/manifest.json is not valid JSON: ${e.message}`); continue; }
  manifests[b] = m;

  check(m.manifest_version === 3, `${b}: manifest_version must be 3`);
  check(m.name === '__MSG_extName__', `${b}: name must be __MSG_extName__`);
  check(typeof m.description === 'string' && m.description.length > 0, `${b}: missing description`);
  // AMO rejects a manifest description longer than 250 chars (web-ext lint JSON_INVALID).
  check(typeof m.description === 'string' && m.description.length <= 250,
    `${b}: description must be <= 250 chars (AMO); got ${m.description ? m.description.length : 0}`);
  check(m.default_locale === 'en', `${b}: default_locale must be en`);

  // ── version single-sourcing ────────────────────────────────
  check(m.version === VERSION, `${b}: manifest version "${m.version}" !== package.json "${VERSION}"`);

  // ── action / icons ─────────────────────────────────────────
  check(m.action && typeof m.action.default_popup === 'string', `${b}: action.default_popup missing`);
  check(m.icons && m.icons['16'] && m.icons['128'], `${b}: icons 16/128 missing`);

  // ── referenced local files exist ───────────────────────────
  const refs = [];
  if (m.action && m.action.default_popup) refs.push(m.action.default_popup);
  if (m.side_panel && m.side_panel.default_path) refs.push(m.side_panel.default_path);
  if (m.sidebar_action && m.sidebar_action.default_panel) refs.push(m.sidebar_action.default_panel);
  const bg = m.background || {};
  if (bg.service_worker) refs.push(bg.service_worker);
  if (Array.isArray(bg.scripts)) for (const s of bg.scripts) refs.push(s);
  if (m.icons) for (const ic of Object.values(m.icons)) refs.push(ic);
  for (const r of refs) check(fs.existsSync(path.join(dir, r)), `${b}: referenced file missing: ${r}`);

  // default_locale messages file must exist and define extName.
  const msgPath = path.join(dir, '_locales', m.default_locale || 'en', 'messages.json');
  let okMsg = fs.existsSync(msgPath);
  check(okMsg, `${b}: _locales/${m.default_locale || 'en'}/messages.json missing`);
  if (okMsg) {
    try {
      const msgs = JSON.parse(fs.readFileSync(msgPath, 'utf8'));
      check(msgs.extName && msgs.extName.message, `${b}: messages.json missing extName`);
    } catch (e) { check(false, `${b}: messages.json invalid: ${e.message}`); }
  }

  // ── background.js must be one of the referenced scripts ────
  check(fs.existsSync(path.join(dir, 'background.js')), `${b}: background.js missing`);

  // ── CHANGELOG carries this version ─────────────────────────
  const clPath = path.join(dir, 'CHANGELOG.md');
  let okCl = fs.existsSync(clPath);
  check(okCl, `${b}: CHANGELOG.md missing`);
  if (okCl) {
    const cl = fs.readFileSync(clPath, 'utf8');
    const heading = new RegExp(`^##\\s+v${VERSION.replace(/\./g, '\\.')}(?:\\s|$)`, 'm');
    check(heading.test(cl), `${b}: CHANGELOG.md missing "## v${VERSION}" heading`);

    // Sequence linter: every "## vX.Y.Z" heading must be unique and strictly
    // ascending in file order (the project's sequential-bump rule), and the
    // highest must equal the package version.
    const versions = [...cl.matchAll(/^##\s+v(\d+)\.(\d+)\.(\d+)(?:\s|$)/gm)]
      .map(m => ({ raw: m[0].trim(), v: [+m[1], +m[2], +m[3]] }));
    const seen = new Set();
    let dupes = [];
    for (const { raw } of versions) { if (seen.has(raw)) dupes.push(raw); seen.add(raw); }
    check(dupes.length === 0, `${b}: CHANGELOG has duplicate version headings: ${dupes.join(', ')}`);
    const cmp = (a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
    let ascending = true;
    for (let i = 1; i < versions.length; i++) {
      if (cmp(versions[i].v, versions[i - 1].v) <= 0) { ascending = false; break; }
    }
    check(ascending, `${b}: CHANGELOG version headings are not strictly ascending`);
    if (versions.length) {
      const highest = versions.reduce((a, b) => (cmp(b.v, a.v) > 0 ? b : a)).v.join('.');
      check(highest === VERSION, `${b}: CHANGELOG highest version ${highest} !== package ${VERSION}`);
    }
  }
}

// ── browser-specific manifest shape ──────────────────────────
if (manifests.Chrome_CDNs_WAFs_Detector && manifests.FireFox_CDNs_WAFs_Detector) {
  const c = manifests.Chrome_CDNs_WAFs_Detector;
  const f = manifests.FireFox_CDNs_WAFs_Detector;
  check(c.background && c.background.service_worker, 'Chrome: background.service_worker required');
  check(!c.background || !c.background.scripts, 'Chrome: must not use background.scripts');
  check(f.background && Array.isArray(f.background.scripts), 'Firefox: background.scripts[] required');
  check(f.browser_specific_settings && f.browser_specific_settings.gecko, 'Firefox: gecko settings required');
  check(f.browser_specific_settings.gecko.id, 'Firefox: gecko.id required');

  // ── AMO data-collection consent (mandatory since 2025-11-03) ──
  // Firefox rejects new submissions without gecko.data_collection_permissions.
  // This extension is opt-in for any off-device transmission (crowd reporting
  // is OFF by default), so it must declare required:["none"] and the optional
  // categories it CAN send when the user enables reporting.
  const dc = f.browser_specific_settings.gecko.data_collection_permissions;
  check(dc && typeof dc === 'object', 'Firefox: gecko.data_collection_permissions required (AMO)');
  if (dc) {
    check(Array.isArray(dc.required) && dc.required.length === 1 && dc.required[0] === 'none',
      'Firefox: data_collection_permissions.required must be ["none"] (reporting is opt-in)');
    const VALID_OPTIONAL = new Set(['authenticationInfo', 'bookmarksInfo', 'browsingActivity',
      'financialAndPaymentInfo', 'healthInfo', 'locationInfo', 'personalCommunications',
      'personallyIdentifyingInfo', 'searchTerms', 'technicalAndInteraction', 'websiteActivity',
      'websiteContent']);
    check(Array.isArray(dc.optional), 'Firefox: data_collection_permissions.optional must be an array');
    if (Array.isArray(dc.optional)) {
      check(dc.optional.every(x => VALID_OPTIONAL.has(x)),
        `Firefox: data_collection_permissions.optional has invalid types: ${dc.optional.filter(x => !VALID_OPTIONAL.has(x)).join(', ')}`);
      // The crowd report sends page headers + the domain → these two are honest.
      check(dc.optional.includes('websiteContent') && dc.optional.includes('browsingActivity'),
        'Firefox: optional must include websiteContent + browsingActivity (crowd report contents)');
    }
  }
}

// ── build parity: byte-identical except manifest.json ────────
function walk(dir, base) {
  let out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name.startsWith('.')) continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) out = out.concat(walk(full, base));
    else out.push(path.relative(base, full));
  }
  return out;
}
{
  const [cb, fb] = BUILDS;
  const cDir = path.join(ROOT, cb), fDir = path.join(ROOT, fb);
  const cFiles = walk(cDir, cDir).sort();
  const fFiles = walk(fDir, fDir).sort();
  const onlyC = cFiles.filter(x => !fFiles.includes(x));
  const onlyF = fFiles.filter(x => !cFiles.includes(x));
  check(onlyC.length === 0, `${cb} has files absent from Firefox: ${onlyC.join(', ')}`);
  check(onlyF.length === 0, `Firefox has files absent from ${cb}: ${onlyF.join(', ')}`);

  let differing = [];
  for (const rel of cFiles) {
    if (!fFiles.includes(rel)) continue;
    if (rel === 'manifest.json') continue; // the one allowed difference
    const a = fs.readFileSync(path.join(cDir, rel));
    const b = fs.readFileSync(path.join(fDir, rel));
    if (!a.equals(b)) differing.push(rel);
  }
  check(differing.length === 0,
    `builds differ outside manifest.json: ${differing.join(', ')}`);
}

// ── report ───────────────────────────────────────────────────
if (failures.length) {
  console.error(`\n✗ test-manifest: ${failures.length} failure(s), ${pass} passed:`);
  for (const f of failures) console.error('  - ' + f);
  process.exit(1);
}
console.log(`✓ test-manifest: ${pass} assertions passed (version ${VERSION}, both builds at parity).`);