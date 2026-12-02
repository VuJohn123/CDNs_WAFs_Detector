// sync-version.js — single source of truth for the extension version.
// ============================================================
// The version lives in package.json. This script propagates it into both
// manifests and verifies the CHANGELOGs carry a matching "## v<version>"
// heading, so the manifests / changelog can never silently drift from the
// package version.
//
//   node scripts/sync-version.js           # write manifests, verify changelogs
//   node scripts/sync-version.js --check    # verify only (no writes); non-zero exit on drift
//
// Zero dependencies. Safe to run from CI.
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const CHECK_ONLY = process.argv.includes('--check');

function readJSON(p) {
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}

// Replace the "version" field in a manifest without reformatting the rest of
// the file (targeted regex, not a full JSON re-stringify) to avoid churn.
function setManifestVersion(jsonPath, version) {
  const src = fs.readFileSync(jsonPath, 'utf8');
  const re = /("version"\s*:\s*")([^"]*)(")/;
  if (!re.test(src)) throw new Error(`No "version" field found in ${jsonPath}`);
  const out = src.replace(re, `$1${version}$3`);
  if (out !== src && !CHECK_ONLY) fs.writeFileSync(jsonPath, out);
  const current = readJSON(jsonPath).version;
  return { current, ok: current === version };
}

function changelogHasVersion(mdPath, version) {
  const src = fs.readFileSync(mdPath, 'utf8');
  const heading = new RegExp(`^##\\s+v${version.replace(/\./g, '\\.')}(?:\\s|$)`, 'm');
  return heading.test(src);
}

// Keep package-lock.json's embedded version fields in lockstep with
// package.json (both the top-level "version" and packages[""].version), so
// `npm ci` stays deterministic and never reports drift.
function syncLockfileVersion(version) {
  const lockPath = path.join(ROOT, 'package-lock.json');
  if (!fs.existsSync(lockPath)) return { ok: true, current: version };
  const src = fs.readFileSync(lockPath, 'utf8');
  const out = src
    .replace(/("version"\s*:\s*")([^"]*)(")/, `$1${version}$3`)
    .replace(/("packages"\s*:\s*\{\s*""\s*:\s*\{[^}]*?"version"\s*:\s*")([^"]*)(")/s, `$1${version}$3`);
  if (out !== src && !CHECK_ONLY) fs.writeFileSync(lockPath, out);
  const current = readJSON(lockPath).version;
  return { ok: current === version, current };
}

function main() {
  const pkg = readJSON(path.join(ROOT, 'package.json'));
  const version = String(pkg.version || '').trim();
  if (!/^\d+\.\d+\.\d+$/.test(version)) {
    console.error(`FAIL: package.json version "${version}" is not X.Y.Z`);
    process.exit(1);
  }

  const builds = ['Chrome_CDNs_WAFs_Detector', 'FireFox_CDNs_WAFs_Detector'];
  const problems = [];

  for (const b of builds) {
    const manifest = path.join(ROOT, b, 'manifest.json');
    const changelog = path.join(ROOT, b, 'CHANGELOG.md');

    const m = setManifestVersion(manifest, version);
    if (!m.ok) problems.push(`${b}/manifest.json version is "${m.current}" (expected ${version})`);

    if (!changelogHasVersion(changelog, version)) {
      problems.push(`${b}/CHANGELOG.md missing "## v${version}" heading`);
    }
  }

  const lock = syncLockfileVersion(version);
  if (!lock.ok) problems.push(`package-lock.json version is "${lock.current}" (expected ${version})`);

  if (problems.length) {
    console.error('Version drift detected:');
    for (const p of problems) console.error('  - ' + p);
    if (CHECK_ONLY) console.error('\nRun `npm run version:sync` to fix the manifests and lockfile.');
    process.exit(1);
  }

  console.log(`Version ${version} in sync across package.json, package-lock.json, both manifests, and both CHANGELOGs.`);
}

main();