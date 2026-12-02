// test-perf.js — static performance-budget guards (2026 MV3 guidance).
// ============================================================
// Zero dependencies: `node test/test-perf.js`.
// Chrome's 2026 performance guidance: an extension's page cost is dominated by
// content scripts (multiplied by every tab/frame), and a service worker that
// never sleeps holds memory all day. This test pins the cheap, mechanical rules
// so a future edit can't silently regress them. (Subjective timing budgets are
// covered by the manual Lighthouse/Playwright check documented in PRODUCTION.md.)
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const BUILDS = ['Chrome_CDNs_WAFs_Detector', 'FireFox_CDNs_WAFs_Detector'];

let pass = 0;
const failures = [];
function check(cond, msg) { if (cond) pass++; else failures.push(msg); }

for (const b of BUILDS) {
  const dir = path.join(ROOT, b);
  const m = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
  const bg = fs.readFileSync(path.join(dir, 'background.js'), 'utf8');

  // 1) Content scripts must not run in every frame — the #1 page-cost multiplier.
  //    (This extension is ambient via webRequest and ships no content_scripts;
  //    if one is ever added, all_frames:true is forbidden.)
  const cs = Array.isArray(m.content_scripts) ? m.content_scripts : [];
  check(cs.every(c => c.all_frames !== true),
    `${b}: content_scripts must not set all_frames:true (runs in every iframe/trackers)`);
  check(cs.every(c => !(Array.isArray(c.matches) && c.matches.includes('<all_urls>') && c.all_frames === true)),
    `${b}: <all_urls> + all_frames content script is forbidden`);

  // 2) No setInterval in the service worker — timers die on suspension; use alarms.
  check(!/\bsetInterval\s*\(/.test(bg),
    `${b}: background.js must not use setInterval (unreliable in MV3; use chrome.alarms)`);

  // 3) No unload handlers — they invalidate the back/forward cache (bfcache).
  check(!/addEventListener\(\s*['"]unload['"]/.test(bg) && !/\.onunload\s*=/.test(bg),
    `${b}: background.js must not register unload handlers (breaks bfcache; use pagehide/tabs.onRemoved)`);

  // 4) No keep-alive alarm — let the service worker sleep (2026 guidance).
  check(!/KEEPALIVE_ALARM/.test(bg),
    `${b}: no keep-alive alarm (the SW should sleep; active work resets the idle timer)`);
}

// ── report ───────────────────────────────────────────────────
if (failures.length) {
  console.error(`\n✗ test-perf: ${failures.length} failure(s), ${pass} passed:`);
  for (const f of failures) console.error('  - ' + f);
  process.exit(1);
}
console.log(`✓ test-perf: ${pass} assertions passed.`);