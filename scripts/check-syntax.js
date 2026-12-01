// check-syntax.js — run `node --check` on every shipped .js file.
// ============================================================
// Zero dependencies. Recurses the two build folders plus test/ and scripts/,
// reports OK/FAIL per file, and exits non-zero if any file fails to parse.
'use strict';
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const TARGETS = [
  'Chrome_CDNs_WAFs_Detector',
  'FireFox_CDNs_WAFs_Detector',
  'test',
  'scripts',
];

function walk(dir, out) {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, out);
    else if (entry.isFile() && entry.name.endsWith('.js')) out.push(full);
  }
}

function main() {
  const files = [];
  for (const t of TARGETS) walk(path.join(ROOT, t), files);

  let failed = 0;
  for (const f of files) {
    const rel = path.relative(ROOT, f);
    try {
      execFileSync(process.execPath, ['--check', f], { stdio: 'pipe' });
      console.log('OK   ' + rel);
    } catch (e) {
      failed++;
      console.log('FAIL ' + rel);
      const msg = (e.stderr && e.stderr.toString()) || (e.stdout && e.stdout.toString()) || e.message;
      console.log(msg.trim().split('\n').map(l => '     ' + l).join('\n'));
    }
  }

  console.log(`\n${files.length - failed}/${files.length} files passed syntax check.`);
  if (failed) process.exit(1);
}

main();