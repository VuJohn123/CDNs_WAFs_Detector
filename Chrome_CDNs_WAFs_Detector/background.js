// ============================================================
// Multi-CDN/WAF Detector — background.js
// (See CHANGELOG.md for version history — this header comment went
// stale across enough releases, same as the one in popup.js, that it's
// not maintained here anymore.)
//
// CROSS-BROWSER NOTE (Chrome / Edge / Opera / Firefox, all MV3):
// - Uses `self` (not `window`) for shared globals — valid in both the
//   Chromium service-worker context and Firefox's background-page fallback.
// - Uses `chrome.*` namespace — Firefox aliases `chrome` to `browser`
//   automatically, and every API called here (storage, cookies, runtime)
//   is Promise-compatible on both, so no callback/Promise branching needed.
// - `importScripts()` works identically in a Chromium service worker and
//   in Firefox's non-module background script (manifest's "scripts" key).
// - No localStorage/sessionStorage/DOMParser — unavailable in service
//   workers and intentionally avoided so the same file runs unmodified
//   under either background mode declared in manifest.json.
// ============================================================

// Shared by every provider's probe handlers (see cloudflare.js for the
// clearest example: /cdn-cgi/trace, /cdn-cgi/rum, /cdn-cgi/zaraz/i.js, and
// /cdn-cgi/challenge-platform/ all previously trusted a 200 status code
// alone, with no check that the body was actually the specific small
// payload those internal endpoints return. A domain whose origin does
// SPA-style catch-all routing (return 200 + index.html for literally any
// unmatched path — common with client-side routers) would make every one
// of those probes fire as a false positive, since they'd all just get
// back the same 200 HTML shell regardless of the path requested. This
// doesn't fully solve "is this response actually meaningful" in general,
// but it catches the specific, common failure mode: a full HTML document
// where a provider's internal endpoint should return a small, specific,
// non-HTML payload.
self._looksLikeGenericHtmlFallback = function(text) {
  if (!text) return false;
  const head = text.slice(0, 400).toLowerCase();
  return head.includes('<!doctype html') || /<html[\s>]/.test(head);
};

importScripts(
  'cloudflare.js',
  'google.js',
  'akamai.js',
  'fastly.js',
  'imperva.js',
  'cloudfront.js',
  'azure.js',
  'sucuri.js',
  'vercel.js',
  'netlify.js',
  'bunnycdn.js',
  'stackpath.js',
  'keycdn.js',
  'gcore.js',
  'datadome.js',
  'perimeterx.js',
  'f5distributed.js',
  'tencenteo.js',
  'alicdn.js',
  'arvancloud.js',
  'vncdn.js',
  'flyio.js',
  'render.js',
  'railway.js',
  'denodeploy.js',
  'heroku.js',
  // v9.5.20 new providers
  'litespeed.js',
  'azion.js',
  'kasada.js',
  'volcengine.js',
  'globalcdn.js',
  'cncdn.js',
  'netacea.js',
  'safeline.js',
  'botweak.js',
  // v9.5.33 new providers (documented signals only)
  'awswaf.js',
  'cequence.js'
);

// ── Constants ─────────────────────────────────────────────────
const DAY_MS           = 24 * 60 * 60 * 1000;
const CACHE_TTL_MS     = 5 * 60 * 1000;
const FETCH_TIMEOUT_MS = 8000;
const PROBE_TIMEOUT_MS = 6000;
const DOH_TIMEOUT_MS   = 6000;
const PROBE_CONCURRENCY = 8; // bumped from 6 — all probes hit the same origin (HTTP/2+ multiplexes fine), low risk

// Bump this whenever scoring/signal logic changes meaningfully, so existing
// cache entries (which may reflect outdated logic) are invalidated automatically.
const ENGINE_VERSION = 3;

// #7 (reliability upgrade): one-time cleanup of storage.local keys left
// behind by features removed in the v9.5.0 decluttering pass (adaptive
// density, baseline comparison, per-flag review state, batch-from-bookmark,
// weekly digest, manual RUM entry, service-tier, robots.txt OSINT,
// blast-radius, and the old auto-suggest-rule cache). Guarded by a
// SCHEMA_VERSION marker in storage.local so it only ever runs once per
// install, regardless of how many times the service worker restarts.
const SCHEMA_VERSION = 1;
const DEAD_STORAGE_KEYS = [
  'flagged_for_review',
  'group_usage_stats',
  'rum_vitals_by_provider',
  'batch_prefill_domains',
  'pending_custom_rule_draft'
];
async function runStorageMigration() {
  try {
    const { schema_version } = await chrome.storage.local.get('schema_version');
    if (schema_version === SCHEMA_VERSION) return;
    await chrome.storage.local.remove(DEAD_STORAGE_KEYS);
    await chrome.storage.local.set({ schema_version: SCHEMA_VERSION });
  } catch { /* storage unavailable — nothing to do, will retry next SW start */ }
}
runStorageMigration();

// rangesReady is a Promise that resolves once IP-range lists have been loaded
// from cache (or fetched fresh). It is assigned once loadCachedRanges() is
// defined further below. performScan() always awaits it so IP-signal scoring
// never runs before the ranges are available, even on a cold service-worker
// wake-up where the assignment happens before any scan can be triggered.
let rangesReady;   // assigned at module init after loadCachedRanges() is defined

// A lightweight hash of the active provider set + engine version. Cache
// entries are keyed against this so that loading new/updated provider
// files (different probe count, different ids) naturally busts stale cache
// instead of silently returning results scored under old rules.
function computeRulesHash() {
  const providers = self.CDN_PROVIDERS || [];
  const sig = providers
    .map(p => `${p.id}:${(p.probes || []).length}:${(p.cnamePatterns || []).length}`)
    .sort()
    .join('|');
  let h = 0;
  const full = `${ENGINE_VERSION}|${sig}`;
  for (let i = 0; i < full.length; i++) h = (h * 31 + full.charCodeAt(i)) >>> 0;
  return h.toString(36);
}

// Multi-provider DoH fallback — if Cloudflare DoH fails, try Google, then NextDNS
// All are RFC 8484 compliant. We try in order and use the first success.
const DOH_PROVIDERS = [
  'https://cloudflare-dns.com/dns-query',
  'https://dns.google/dns-query',
  'https://dns.nextdns.io/dns-query'
];

// ── CIDR matching ─────────────────────────────────────────────
function ip4Int(ip) {
  return ip.split('.').reduce((a, o) => (a * 256 + parseInt(o, 10)) >>> 0, 0);
}
function inCIDR4(ip, cidr) {
  const [base, bits] = cidr.split('/');
  const mask = (0xffffffff << (32 - +bits)) >>> 0;
  return (ip4Int(ip) & mask) === (ip4Int(base) & mask);
}

// Full IPv6 -> 128-bit BigInt, expanding "::" correctly regardless of
// where it occurs (start/middle/end) and how many groups it elides.
function ip6ToBigInt(ip) {
  const clean = ip.split('%')[0]; // strip zone index if present
  let head = [], tail = [];
  if (clean.includes('::')) {
    const [h, t] = clean.split('::');
    head = h ? h.split(':') : [];
    tail = t ? t.split(':') : [];
  } else {
    head = clean.split(':');
  }
  const missing = 8 - head.length - tail.length;
  const groups = [...head, ...Array(Math.max(missing, 0)).fill('0'), ...tail];
  let n = 0n;
  for (const g of groups) n = (n << 16n) | BigInt(parseInt(g || '0', 16));
  return n;
}
function inCIDR6(ip, cidr) {
  const [base, bitsStr] = cidr.split('/');
  const bits = +bitsStr;
  const ipN   = ip6ToBigInt(ip);
  const baseN = ip6ToBigInt(base);
  const mask  = bits === 0 ? 0n : (((1n << 128n) - 1n) << BigInt(128 - bits)) & ((1n << 128n) - 1n);
  return (ipN & mask) === (baseN & mask);
}
function ipMatches(ip, v4, v6) {
  if (!ip) return false;
  try {
    if (ip.includes(':')) return (v6 || []).some(c => inCIDR6(ip, c));
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return (v4 || []).some(c => inCIDR4(ip, c));
  } catch { /* malformed IP/CIDR — treat as no match */ }
  return false;
}

// ── Timeout fetch ─────────────────────────────────────────────
async function fetchT(url, opts = {}, ms = FETCH_TIMEOUT_MS) {
  const ctrl  = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  try { return await fetch(url, { ...opts, signal: ctrl.signal }); }
  finally { clearTimeout(timer); }
}

// ── Retrying fetch + per-host circuit breaker (upgrades #6 / #3) ──
// For auxiliary/enrichment calls only (crt.sh, NVD, check-host.net,
// ipinfo.io, Wayback, provider status pages) — never for the core scan's
// own probes (doh/fetchT), which must keep failing fast so one slow
// upstream can't stall a whole scan.
//
// #6: exponential backoff (300ms / 600ms / 1200ms), 3 attempts total.
// #3: after CIRCUIT_BREAKER_THRESHOLD consecutive failures against a host,
// further calls to that host short-circuit immediately (no network attempt)
// for CIRCUIT_BREAKER_COOLDOWN_MS, so a dead upstream stops paying the full
// retry+timeout cost on every subsequent scan. State is in-memory only
// (module scope) — it's fine for it to reset on a SW restart, since a
// fresh attempt after a restart is exactly what "half-open" would do anyway.
const CIRCUIT_BREAKER_THRESHOLD    = 4;
const CIRCUIT_BREAKER_COOLDOWN_MS  = 2 * 60 * 1000; // 2 minutes
const _circuitState = new Map(); // host -> { failures, openedAt }

function hostOf(url) {
  try { return new URL(url).hostname; } catch { return url; }
}
function isCircuitOpen(host) {
  const st = _circuitState.get(host);
  if (!st || st.failures < CIRCUIT_BREAKER_THRESHOLD) return false;
  if (Date.now() - st.openedAt > CIRCUIT_BREAKER_COOLDOWN_MS) {
    _circuitState.delete(host); // cooldown elapsed — half-open, allow a fresh attempt
    return false;
  }
  return true;
}
function recordCircuitResult(host, ok) {
  if (ok) { _circuitState.delete(host); return; }
  const st = _circuitState.get(host) || { failures: 0, openedAt: 0 };
  st.failures += 1;
  if (st.failures === CIRCUIT_BREAKER_THRESHOLD) st.openedAt = Date.now();
  _circuitState.set(host, st);
}

async function fetchWithRetry(url, opts = {}, ms = FETCH_TIMEOUT_MS, retries = 3) {
  const host = hostOf(url);
  if (isCircuitOpen(host)) {
    throw new Error(`${host} temporarily disabled after repeated failures — will retry automatically in a couple of minutes`);
  }
  const delays = [300, 600, 1200];
  let lastErr;
  for (let attempt = 0; attempt < retries; attempt++) {
    try {
      const res = await fetchT(url, opts, ms);
      if (res.ok || (res.status >= 400 && res.status < 500)) {
        // Success, or a client error a retry won't fix (404/403/...) — stop here.
        recordCircuitResult(host, res.ok);
        return res;
      }
      lastErr = new Error(`HTTP ${res.status}`);
    } catch (err) {
      lastErr = err;
    }
    if (attempt < retries - 1) await new Promise(r => setTimeout(r, delays[attempt] ?? 1200));
  }
  recordCircuitResult(host, false);
  throw lastErr || new Error('fetchWithRetry: exhausted retries');
}

// ── DoH query with multi-provider fallback ───────────────────
// Returns parsed JSON or null. Tries each provider in order.
async function doh(domain, type) {
  for (const provider of DOH_PROVIDERS) {
    try {
      const res = await fetchT(
        `${provider}?name=${encodeURIComponent(domain)}&type=${type}`,
        { headers: { Accept: 'application/dns-json' }, cache: 'no-store' },
        DOH_TIMEOUT_MS
      );
      if (res.ok) {
        const json = await res.json();
        // Validate we got a real DNS response structure
        if (json && typeof json.Status === 'number') return json;
      }
    } catch { /* try next provider */ }
  }
  return null;
}

// ── Unified DNS lookup: A, AAAA, CNAME, MX, NS, TXT ─────────
// Returns { ips, cname, mxRecords, nsRecords, txtRecords, minTTL }
// NS is used for vanity-NS CDN detection (Cloudflare, Azure, etc.)
// TXT is used for verification tokens (Google, Azure, etc.)
async function doHLookup(domain) {
  const ips    = [];
  let   cname  = null;
  const mx     = [];
  const ns     = [];
  const txt    = [];
  let   minTTL = Infinity;

  await Promise.allSettled([
    doh(domain, 'A').then(d => {
      for (const r of (d?.Answer || [])) {
        if (r.type === 1) {
          const ip = r.data.trim();
          if (!ips.includes(ip)) ips.push(ip);
          if (r.TTL < minTTL) minTTL = r.TTL;
        }
        // A query also returns CNAMEs in Answer section
        if (r.type === 5 && !cname) cname = r.data.toLowerCase().replace(/\.$/, '');
      }
    }),
    doh(domain, 'AAAA').then(d => {
      for (const r of (d?.Answer || [])) {
        if (r.type === 28) {
          const ip = r.data.trim().toLowerCase();
          if (!ips.includes(ip)) ips.push(ip);
          if (r.TTL < minTTL) minTTL = r.TTL;
        }
        if (r.type === 5 && !cname) cname = r.data.toLowerCase().replace(/\.$/, '');
      }
    }),
    doh(domain, 'CNAME').then(d => {
      // Explicit CNAME query — overrides any cname found above if both present
      const rec = (d?.Answer || []).find(r => r.type === 5);
      if (rec) cname = rec.data.toLowerCase().replace(/\.$/, '');
    }),
    doh(domain, 'MX').then(d => {
      for (const r of (d?.Answer || []))
        if (r.type === 15) {
          const host = (r.data.trim().split(/\s+/)[1] || '').toLowerCase().replace(/\.$/, '');
          if (host && !mx.includes(host)) mx.push(host);
        }
    }),
    doh(domain, 'NS').then(d => {
      for (const r of (d?.Answer || []))
        if (r.type === 2) {
          const host = r.data.trim().toLowerCase().replace(/\.$/, '');
          if (host && !ns.includes(host)) ns.push(host);
        }
    }),
    doh(domain, 'TXT').then(d => {
      for (const r of (d?.Answer || []))
        if (r.type === 16) txt.push((r.data || '').replace(/^"|"$/g, '').toLowerCase());
    }),
  ]);

  return {
    ips,
    cname,
    mxRecords:  mx,
    nsRecords:  ns,
    txtRecords: txt,
    minTTL: minTTL === Infinity ? null : minTTL
  };
}

// ── NS pattern matching (providers that use vanity NS) ────────
const NS_PATTERNS = [
  { re: /\.ns\.cloudflare\.com$/, signal: 'cfCname',     pid: 'cloudflare' },
  { re: /\.cloudflare\.com$/,     signal: 'cfCname',     pid: 'cloudflare' },
  { re: /akam\.net$/,             signal: 'akamaiCname', pid: 'akamai'     },
  { re: /akamaiedge\.net$/,       signal: 'akamaiCname', pid: 'akamai'     },
  { re: /awsdns-/,                signal: 'cloudfrontIP',pid: 'cloudfront'  }, // Route 53 NS → likely CloudFront
  { re: /azure-dns\./,            signal: 'azureCname',  pid: 'azure'       },
];

// ── IP / domain input detection ───────────────────────────────
function isIPv4(s) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(s) &&
    s.split('.').every(o => +o >= 0 && +o <= 255);
}
function isIPv6(s) {
  return s.includes(':') && /^[0-9a-fA-F:]+$/.test(s);
}
function isIPLiteral(s) {
  return isIPv4(s) || isIPv6(s);
}

// Defense-in-depth: the popup validates input before sending, but the scan
// port / onMessage handlers pass msg.domain straight into performScan(), which
// builds fetch() URLs from it. Re-validate here so a malformed/hostile target
// (e.g. containing a path, "@", or scheme) can never reach the network layer.
function isValidScanDomain(d) {
  return typeof d === 'string' && d.length > 1 && d.length < 256 &&
    /^[a-z0-9][a-z0-9.\-]*\.[a-z]{2,}$/i.test(d);
}

// ── Reverse DNS (PTR) via DoH ─────────────────────────────────
function ipToPtrName(ip) {
  if (isIPv4(ip)) return ip.split('.').reverse().join('.') + '.in-addr.arpa';
  if (isIPv6(ip)) {
    // Expand to full 8-group form, then nibble-reverse for ip6.arpa
    const parts = ip.split('::');
    let groups;
    if (parts.length === 2) {
      const head = parts[0] ? parts[0].split(':') : [];
      const tail = parts[1] ? parts[1].split(':') : [];
      const fill = Array(8 - head.length - tail.length).fill('0');
      groups = [...head, ...fill, ...tail];
    } else {
      groups = ip.split(':');
    }
    const nibbles = groups.map(g => g.padStart(4, '0')).join('').split('').reverse();
    return nibbles.join('.') + '.ip6.arpa';
  }
  return null;
}

async function reversePtr(ip) {
  const name = ipToPtrName(ip);
  if (!name) return null;
  try {
    const d = await doh(name, 'PTR');
    const rec = (d?.Answer || []).find(r => r.type === 12);
    return rec ? rec.data.toLowerCase().replace(/\.$/, '') : null;
  } catch { return null; }
}

// ── RDAP (ASN / org) lookup — replaces legacy whois, no API key needed ─
// Uses the IANA RDAP bootstrap redirector which is publicly accessible.
async function rdapLookup(ip) {
  try {
    const res = await fetchT(`https://rdap.org/ip/${encodeURIComponent(ip)}`, {
      headers: { Accept: 'application/rdap+json' }
    }, 7000);
    if (!res.ok) return null;
    const j = await res.json();
    const org = (j.entities || [])
      .flatMap(e => e.vcardArray?.[1] || [])
      .find(v => v[0] === 'fn')?.[3] || j.name || null;
    const asnHandle = j.handle || null;
    const cidr = Array.isArray(j.cidr0_cidrs) && j.cidr0_cidrs[0]
      ? `${j.cidr0_cidrs[0].v4prefix || j.cidr0_cidrs[0].v6prefix}/${j.cidr0_cidrs[0].length}`
      : null;
    return { org, asnHandle, cidr, country: j.country || null };
  } catch { return null; }
}

// ── Cross-verification: for each resolved IP, gather PTR + RDAP evidence
// and check it against provider CNAME/NS hints already collected in allSig.
// This produces independent corroboration that isn't based on header spoofing.
async function buildIpEvidence(ips, providers) {
  const evidence = {};
  await runPooled(ips, PROBE_CONCURRENCY, async ip => {
    const [ptr, rdap] = await Promise.all([reversePtr(ip), rdapLookup(ip)]);
    const matchedProviders = [];
    if (ptr) {
      for (const p of providers) {
        for (const { re, signal, pid } of (p.ptrPatterns || [])) {
          if (re.test(ptr)) matchedProviders.push(pid || p.id);
        }
      }
      // Also reuse NS_PATTERNS-style org/ptr hints embedded per-provider via cnamePatterns
      // when the PTR hostname itself looks like a CDN edge node.
      for (const p of providers) {
        for (const { re, signal } of (p.cnamePatterns || [])) {
          if (re.test(ptr)) matchedProviders.push(p.id);
        }
      }
    }
    if (rdap?.org) {
      const orgLower = rdap.org.toLowerCase();
      for (const p of providers) {
        if ((p.orgNames || []).some(n => orgLower.includes(n))) matchedProviders.push(p.id);
      }
    }
    evidence[ip] = {
      ptr,
      org: rdap?.org || null,
      asnHandle: rdap?.asnHandle || null,
      cidr: rdap?.cidr || null,
      country: rdap?.country || null,
      matchedProviders: [...new Set(matchedProviders)]
    };
  });
  return evidence;
}


function parseIPList(p, text, family) {
  if (p.ipConfig?.parseResponse) return p.ipConfig.parseResponse(text, family);
  return text.trim().split('\n').map(l => l.trim()).filter(Boolean);
}

async function refreshAllIPRanges() {
  const providers = self.CDN_PROVIDERS || [];
  await Promise.allSettled(providers.filter(p => p.ipConfig?.v4Url).map(async p => {
    try {
      const ic = p.ipConfig;
      const r4 = await fetchT(ic.v4Url, {}, 10000);
      if (!r4.ok) return;
      const txt4 = await r4.text();
      const p4   = parseIPList(p, txt4, 'v4');
      if (p4.length) ic.v4 = p4;

      if (ic.singleFile) {
        const p6 = parseIPList(p, txt4, 'v6');
        if (p6.length) ic.v6 = p6;
      } else if (ic.v6Url) {
        const r6 = await fetchT(ic.v6Url, {}, 10000);
        if (r6.ok) {
          const p6 = parseIPList(p, await r6.text(), 'v6');
          if (p6.length) ic.v6 = p6;
        }
      }

      if (ic.storageKey)
        await chrome.storage.local.set({ [ic.storageKey]: { v4: ic.v4, v6: ic.v6 } });
    } catch {}
  }));
}

async function loadCachedRanges() {
  const providers = self.CDN_PROVIDERS || [];
  const keys = providers.filter(p => p.ipConfig?.storageKey).map(p => p.ipConfig.storageKey);
  if (!keys.length) return;

  const stored = await chrome.storage.local.get(['ip_refresh_ts', ...keys]);
  for (const p of providers) {
    const cache = p.ipConfig?.storageKey && stored[p.ipConfig.storageKey];
    if (cache?.v4) p.ipConfig.v4 = cache.v4;
    if (cache?.v6) p.ipConfig.v6 = cache.v6;
  }

  const lastTs = stored.ip_refresh_ts || 0;
  if (Date.now() - lastTs > DAY_MS) {
    refreshAllIPRanges()
      .then(() => chrome.storage.local.set({ ip_refresh_ts: Date.now() }))
      .catch(() => {});
  }
}

// ── Scan result cache ─────────────────────────────────────────
function cacheKey(domain) {
  return `scan_${domain}_${computeRulesHash()}`;
}
async function getCached(domain) {
  try {
    const key = cacheKey(domain);
    const d = await chrome.storage.local.get(key);
    const e = d[key];
    if (e && Date.now() - e.ts < CACHE_TTL_MS) return e.result;
  } catch {}
  return null;
}

async function setCached(domain, result) {
  try {
    await chrome.storage.local.set({ [cacheKey(domain)]: { ts: Date.now(), result } });
  } catch {}
}

// ── Scan history (separate from the short-lived cache; kept until user clears it) ─
const HISTORY_KEY      = 'scan_history';
const HISTORY_MAX_ITEMS = 50;

async function addToHistory(domain, result) {
  try {
    const detected = Object.entries(result.providers || {})
      .filter(([, v]) => v.verdict?.detected)
      .map(([id]) => id);
    const entry = {
      domain,
      ts: Date.now(),
      detected,
      ipCount: (result.resolvedIPs || []).length,
      isDirectIP: !!result.isDirectIP
    };
    const { [HISTORY_KEY]: existing = [] } = await chrome.storage.local.get(HISTORY_KEY);
    // Remove any prior entry for the same domain, then prepend the fresh one
    const next = [entry, ...existing.filter(e => e.domain !== domain)].slice(0, HISTORY_MAX_ITEMS);
    await chrome.storage.local.set({ [HISTORY_KEY]: next });
  } catch {}
}

async function getHistory() {
  try {
    const { [HISTORY_KEY]: list = [] } = await chrome.storage.local.get(HISTORY_KEY);
    return list;
  } catch { return []; }
}

async function clearHistory() {
  try { await chrome.storage.local.remove(HISTORY_KEY); } catch {}
}

// ── A4: Diff against the most recent prior scan of the same domain ─
// Must be called BEFORE addToHistory() overwrites the entry for `domain`.
async function diffAgainstHistory(domain, result) {
  try {
    const list = await getHistory();
    const prior = list.find(e => e.domain === domain);
    if (!prior) return null; // first time we've ever scanned this domain
    const nowDetected = Object.entries(result.providers || {})
      .filter(([, v]) => v.verdict?.detected)
      .map(([id]) => id);
    const before = new Set(prior.detected || []);
    const after  = new Set(nowDetected);
    const added   = nowDetected.filter(id => !before.has(id));
    const removed = (prior.detected || []).filter(id => !after.has(id));
    if (!added.length && !removed.length) return { changed: false, priorTs: prior.ts };
    return { changed: true, priorTs: prior.ts, added, removed };
  } catch { return null; }
}

// ── C3: Pinned/bookmarked domains (manual, distinct from auto history) ─
// #6: synced via chrome.storage.sync — see note on WATCHLIST_KEY above.
const PINS_KEY = 'pinned_domains';
async function getPins() {
  try { const { [PINS_KEY]: list = [] } = await chrome.storage.sync.get(PINS_KEY); return list; }
  catch {
    try { const { [PINS_KEY]: list = [] } = await chrome.storage.local.get(PINS_KEY); return list; }
    catch { return []; }
  }
}
async function togglePin(domain) {
  try {
    const list = await getPins();
    const idx = list.indexOf(domain);
    if (idx >= 0) list.splice(idx, 1); else list.unshift(domain);
    const trimmed = list.slice(0, 200);
    try { await chrome.storage.sync.set({ [PINS_KEY]: trimmed }); }
    catch { await chrome.storage.local.set({ [PINS_KEY]: trimmed }); }
    return trimmed;
  } catch { return []; }
}

// ── A4 (improvement): Watchlist — auto re-scan + notify on change ──
// Distinct from pins: pinning is "quick access", watching adds a scheduled
// background re-scan via chrome.alarms and a chrome.notifications alert
// when the detected provider set changes between checks.
//
// #6: Uses chrome.storage.sync (not .local) so the watchlist automatically
// syncs across every Chrome profile signed into the same Google account —
// no server, no Worker, no setup. Chrome's sync quota is small (100KB
// total, ~8KB/item), which is why only small string lists (watchlist, pins)
// use sync; custom provider JSON stays in .local since it can be larger.
const WATCHLIST_KEY = 'watchlist_domains';
const WATCHLIST_ALARM = 'cdnwaf-watchlist-check';
const WATCHLIST_DEFAULT_INTERVAL_MIN = 360; // 6h — gentle default, configurable in Settings

async function getWatchlist() {
  try { const { [WATCHLIST_KEY]: list = [] } = await chrome.storage.sync.get(WATCHLIST_KEY); return list; }
  catch { // sync unavailable (disabled by admin policy, etc.) — fall back to local
    try { const { [WATCHLIST_KEY]: list = [] } = await chrome.storage.local.get(WATCHLIST_KEY); return list; }
    catch { return []; }
  }
}
async function toggleWatch(domain) {
  try {
    const list = await getWatchlist();
    const idx = list.indexOf(domain);
    if (idx >= 0) list.splice(idx, 1); else list.unshift(domain);
    const trimmed = list.slice(0, 100);
    try { await chrome.storage.sync.set({ [WATCHLIST_KEY]: trimmed }); }
    catch { await chrome.storage.local.set({ [WATCHLIST_KEY]: trimmed }); }
    return trimmed;
  } catch { return []; }
}
async function ensureWatchlistAlarm() {
  const settings = await getSettings();
  const minutes = Math.max(60, settings.watchlistIntervalMin || WATCHLIST_DEFAULT_INTERVAL_MIN);
  try {
    chrome.alarms.create(WATCHLIST_ALARM, { periodInMinutes: minutes });
  } catch {}
}
async function runWatchlistCheck() {
  const domains = await getWatchlist();
  for (const domain of domains) {
    try {
      const result = await performScan(domain, () => {});
      const diff = await diffAgainstHistory(domain, result);
      await setCached(domain, result);
      await addToHistory(domain, result);
      if (diff?.changed) {
        const addedNames = (diff.added || []).join(', ');
        const removedNames = (diff.removed || []).join(', ');
        const bits = [addedNames && `+${addedNames}`, removedNames && `−${removedNames}`].filter(Boolean).join(' · ');
        try {
          chrome.notifications.create(`watch-${domain}-${Date.now()}`, {
            type: 'basic',
            iconUrl: 'icons/icon48.png',
            title: `CDN/WAF changed: ${domain}`,
            message: bits || 'Detected provider set changed.',
          });
        } catch {}
      }
    } catch { /* one failed domain shouldn't stop the rest of the watchlist */ }
  }
}

// ── A3: Confidence decay — best-effort "last reviewed" map per provider,
// derived from in-source dated comments at the time this build was authored.
// This is NOT automatic; bump an entry's value when you next verify/update
// that provider file so the staleness warning stays meaningful.
const PROVIDER_LAST_REVIEWED = {
  cloudflare: '2026-01', google: '2026-01', akamai: '2026-01', fastly: '2026-01',
  imperva: '2026-01', cloudfront: '2026-01', azure: '2026-01', sucuri: '2026-01',
  vercel: '2026-01', netlify: '2026-01', bunnycdn: '2026-01', stackpath: '2026-01',
  keycdn: '2026-01', gcore: '2026-01', tencenteo: '2025-06', alicdn: '2025-06',
  // No dated "2026 updates" comment block found in source for these three —
  // treated as last touched earlier, so they decay sooner.
  datadome: '2025-06', perimeterx: '2025-06', f5xc: '2025-06',
  arvancloud: '2025-06',
  // Explicitly marked in-source as an unverified/heuristic header spec —
  // always shown as lower-confidence regardless of decay.
  vncdn: '2025-01',
};
const STALE_AFTER_MONTHS = 6;
function monthsSince(yyyyMm) {
  const [y, m] = yyyyMm.split('-').map(Number);
  const now = new Date();
  return (now.getFullYear() - y) * 12 + (now.getMonth() + 1 - m);
}
function decayInfoFor(pid) {
  const reviewed = PROVIDER_LAST_REVIEWED[pid];
  if (!reviewed) return { lastReviewed: null, stale: false, monthsAgo: null };
  const months = monthsSince(reviewed);
  return { lastReviewed: reviewed, stale: months >= STALE_AFTER_MONTHS, monthsAgo: months };
}

// ── A1: Multi-layer chain ordering ─────────────────────────────
// We only have evidence visible at the client edge — the `Via` header is
// the one standardized field that's supposed to list every proxy hop in
// order (RFC 9110 §7.6.3, outermost-last as written by each hop, but in
// practice CDNs prepend/append inconsistently so we treat order as a
// *signal*, not gospel) — combined with which providers actually got
// detected, so we never invent a hop with no other corroborating evidence.
function inferLayerChain(viaHeaderRaw, detectedProviderIds, providerNameOf) {
  if (!detectedProviderIds.length) return null;
  const via = (viaHeaderRaw || '').toLowerCase();
  if (detectedProviderIds.length === 1) {
    return { chain: [detectedProviderIds[0]], basis: 'single-provider', confidence: 'n/a' };
  }
  if (!via) {
    // Multiple providers detected but no Via header to sequence them —
    // we genuinely don't know the order. Say so instead of guessing.
    return { chain: null, basis: 'no-via-header', confidence: 'unknown' };
  }
  // Via can list multiple hops comma-separated, e.g. "1.1 varnish, 1.1 google".
  // Match each detected provider's known via-token against position in the string.
  const VIA_TOKENS = {
    cloudflare: ['cloudflare'], google: ['google'], akamai: ['akamai'],
    fastly: ['varnish', 'fastly'], cloudfront: ['cloudfront'], azure: ['azure'],
    vercel: ['vercel'], netlify: ['netlify'], bunnycdn: ['bunnycdn', 'bunny'],
    stackpath: ['ecacc', 'ecs', 'edgecast'], keycdn: ['keycdn'], gcore: ['gcore'],
    sucuri: ['sucuri'], tencenteo: ['tencent'], alicdn: ['alicdn', 'alibaba'],
    arvancloud: ['arvan'], vncdn: ['vncdn', 'vnetwork'],
  };
  const positions = [];
  for (const pid of detectedProviderIds) {
    const tokens = VIA_TOKENS[pid] || [];
    let pos = -1;
    for (const t of tokens) { const i = via.indexOf(t); if (i >= 0 && (pos === -1 || i < pos)) pos = i; }
    if (pos >= 0) positions.push({ pid, pos });
  }
  if (positions.length < 2) {
    // Via header exists but didn't mention enough of the detected providers
    // by name (common — many CDNs strip themselves from Via on egress).
    return { chain: null, basis: 'via-incomplete', confidence: 'low', viaHeaderRaw };
  }
  positions.sort((a, b) => a.pos - b.pos);
  // Via order as written is client-facing-first → origin-last per RFC intent,
  // so the chain reads left-to-right as "closest to visitor" → "closest to origin".
  const chain = positions.map(p => p.pid);
  // Note any detected provider that never appeared in Via at all — likely a
  // layer the client edge can't see directly (e.g. a WAF in front of origin
  // that doesn't append itself), surfaced as "position unconfirmed" rather
  // than silently dropped.
  const unconfirmed = detectedProviderIds.filter(pid => !chain.includes(pid));
  return { chain, unconfirmed, basis: 'via-header-order', confidence: 'medium', viaHeaderRaw };
}

// ── C2: Confidence breakdown — approximate, marginal-contribution method.
// We don't modify each provider's score() internals (21 files, high risk of
// drift); instead we toggle each currently-true boolean signal off one at a
// time and re-run score() to see how many points it was worth. This is an
// approximation — if a provider's scoring has caps/clamps or interaction
// effects between signals, the parts won't always sum exactly to the total.
// We label it as such in the UI rather than claim it's exact.
function computeBreakdown(provider, signals, baseScore) {
  const parts = [];
  for (const key of Object.keys(signals)) {
    if (signals[key] !== true) continue; // only booleans that fired contribute
    const probe = { ...signals, [key]: false };
    let altScore = 0;
    try { altScore = provider.score(probe).score || 0; } catch { altScore = baseScore; }
    const delta = baseScore - altScore;
    if (delta > 0) parts.push({ signal: key, points: delta });
  }
  parts.sort((a, b) => b.points - a.points);
  return parts;
}

// ── A2: Origin-IP-leak check (on-demand, not run on every default scan) ─
// Uses crt.sh (public Certificate Transparency log search, no API key) to
// enumerate subdomains/SANs the domain has ever issued certs for, then
// probes a short list of commonly-unprotected subdomains to see whether
// any of them resolve OUTSIDE the IP ranges of the CDN/WAF providers
// already detected for the apex domain. We deliberately do NOT attempt to
// read raw TLS certificate fields via fetch() — the browser/extension API
// surface has no access to the peer certificate, so crt.sh is the only
// honest no-cost source here.
const COMMON_LEAK_SUBDOMAINS = [
  'direct', 'origin', 'origin-www', 'www-origin', 'old', 'dev', 'staging',
  'ftp', 'mail', 'cpanel', 'webdisk', 'autodiscover', 'server', 'host',
  'backend', 'api-origin', 'nocdn', 'bypass', 'secure-origin', 'app-origin',
];
async function crtShSubdomains(domain) {
  try {
    const res = await fetchWithRetry(
      `https://crt.sh/?q=${encodeURIComponent('%.' + domain)}&output=json`,
      {}, 12000
    );
    if (!res.ok) return [];
    const json = await res.json().catch(() => []);
    const names = new Set();
    for (const row of (Array.isArray(json) ? json : [])) {
      for (const n of String(row.name_value || '').split('\n')) {
        const clean = n.trim().toLowerCase().replace(/^\*\./, '');
        if (clean.endsWith(`.${domain}`) || clean === domain) names.add(clean);
      }
    }
    return [...names];
  } catch { return []; }
}
async function checkOriginLeak(domain, knownProviderRanges) {
  const candidates = new Set(COMMON_LEAK_SUBDOMAINS.map(s => `${s}.${domain}`));
  const ctNames = await crtShSubdomains(domain);
  for (const n of ctNames.slice(0, 150)) candidates.add(n);

  const findings = [];
  await runPooled([...candidates], PROBE_CONCURRENCY, async sub => {
    try {
      // Check both A and AAAA — a leak that exists only on IPv6 was
      // previously invisible here, since only A records were queried.
      const [dA, dAAAA] = await Promise.all([doh(sub, 'A'), doh(sub, 'AAAA')]);
      const ips = [
        ...(dA?.Answer || []).filter(r => r.type === 1).map(r => r.data.trim()),
        ...(dAAAA?.Answer || []).filter(r => r.type === 28).map(r => r.data.trim()),
      ];
      for (const ip of ips) {
        const behindKnownCdn = knownProviderRanges.some(({ v4, v6 }) => ipMatches(ip, v4, v6));
        if (!behindKnownCdn) findings.push({ host: sub, ip });
      }
    } catch {}
  });
  return { checkedCount: candidates.size, ctSourceCount: ctNames.length, findings };
}

// ── Shared common-header extraction ──────────────────────────
// Called once per HTTP response; result is merged into every provider's signals.
function extractCommonSignals(res, domain) {
  const hR = n => res.headers.get(n) || '';
  const h  = n => hR(n).toLowerCase();

  // Server-Timing: Cloudflare now emits cfL4, cfWorker, cdn-cache sub-metrics.
  // We flag presence generically — individual providers narrow this down.
  const st = hR('server-timing');

  return {
    hasAge:               res.headers.has('age'),
    hasSMaxAge:           /s-maxage\s*=\s*\d+/i.test(hR('cache-control')),
    timingAllowOrigin:    hR('timing-allow-origin') === '*',
    // HTTP/2 & HTTP/3 — detected via alt-svc or response protocol
    hasAltSvcH3:          /h3/i.test(hR('alt-svc')),
    // NEL / Report-To are strong CDN indicators regardless of provider
    hasNel:               res.headers.has('nel'),
    hasReportTo:          res.headers.has('report-to'),
    // Server-Timing present — individual providers inspect specific metrics
    hasServerTiming:      st.length > 0,
    serverTimingRaw:      st,
    // Via header (generic CDN signal; providers parse specific values)
    viaHeader:            hR('via'),
    // X-Cache (generic; providers check for provider-specific values)
    xCacheHeader:         hR('x-cache'),
    // Regex-escaped domain — for providers matching domain-specific patterns
    // in response bodies (e.g. Imperva's "?d=<domain>" challenge param).
    _domainEscaped:       domain ? domain.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : '',
  };
}

// ── Concurrency-limited task pool ──────────────────────────────
// Runs `items` through `worker` with at most `limit` in flight at once.
// Plain Promise.allSettled over 50-100+ probes fires every request
// simultaneously, which adds noise (easily flagged as a burst by WAFs)
// and increases tail latency; this keeps a steady, bounded window instead.
async function runPooled(items, limit, worker) {
  let idx = 0;
  async function runNext() {
    while (idx < items.length) {
      const i = idx++;
      await worker(items[i], i);
    }
  }
  const workers = Array(Math.min(limit, items.length)).fill(0).map(runNext);
  await Promise.allSettled(workers);
}

// ── Main scan ─────────────────────────────────────────────────
async function performScan(domain, progress) {
  // Reject anything that isn't a bare domain or IP literal before any network
  // use (see isValidScanDomain) — the popup already guards this, but the port
  // and onMessage paths do not, so enforce it at the engine boundary too.
  if (!isIPLiteral(domain) && !isValidScanDomain(domain)) {
    throw new Error('Invalid target — enter a domain (example.com) or IP (1.2.3.4)');
  }
  ensureOffscreenDocument(); // lazy, one-shot cache warm-up (non-blocking, never at startup)
  await rangesReady;
  const providers = self.CDN_PROVIDERS || [];
  const allSig    = Object.fromEntries(providers.map(p => {
    const s = p.freshSignals();
    s.dnsShortTtl     = false;
    s.dnsVeryShortTtl = false;
    return [p.id, s];
  }));
  let resolvedIPs = [];
  const isDirectIP = isIPLiteral(domain);

  // ── Phase 1: DNS/DoH + Cookies (parallel) ────────────────
  if (isDirectIP) {
    // Direct IP scan: skip DNS resolution, use the literal IP as the only target.
    resolvedIPs = [domain];
    progress({ pct: 8, activity: 'Direct IP target — skipping DNS…' });

    for (const p of providers) {
      if (p.ipConfig?.ipSignal && ipMatches(domain, p.ipConfig.v4, p.ipConfig.v6))
        allSig[p.id][p.ipConfig.ipSignal] = true;
    }
  } else {
  progress({ pct: 5, activity: 'DNS lookup (A/AAAA/CNAME/MX/NS/TXT/HTTPS)…' });

  await Promise.allSettled([

    // DNS: A, AAAA, CNAME, MX, NS, TXT
    doHLookup(domain).then(({ ips, cname, mxRecords, nsRecords, txtRecords, minTTL }) => {
      resolvedIPs = ips;

      // TTL thresholds: CDNs typically use ≤300s; very short (<60s) is strong
      const shortTtl     = minTTL !== null && minTTL < 300;
      const veryShortTtl = minTTL !== null && minTTL < 60;

      // IP range matching
      for (const ip of ips) {
        for (const p of providers) {
          if (p.ipConfig?.ipSignal && ipMatches(ip, p.ipConfig.v4, p.ipConfig.v6))
            allSig[p.id][p.ipConfig.ipSignal] = true;
        }
      }

      // CNAME pattern matching
      if (cname) {
        for (const p of providers)
          for (const { re, signal } of (p.cnamePatterns || []))
            if (re.test(cname)) allSig[p.id][signal] = true;
      }

      // Domain-suffix matching: reuse the same cnamePatterns against the
      // scanned domain ITSELF, not just its resolved CNAME target. Needed
      // for platform hostnames that resolve via A/AAAA directly (no CNAME
      // hop at all) — e.g. scanning a *.vercel.app or *.up.railway.app
      // domain directly, or a Google-owned subdomain like mail.google.com,
      // where there's simply no separate CNAME to inspect because the
      // domain under scan already IS the platform's own hostname. Low
      // effectiveness for third-party domains fronted by these platforms
      // (their own custom domain won't end in the platform's suffix), but
      // free, exact-match, and zero risk of false positives when it does
      // fire — so it's worth having as one more signal.
      for (const p of providers)
        for (const { re, signal } of (p.cnamePatterns || []))
          if (re.test(domain)) allSig[p.id][signal] = true;

      // MX pattern matching
      for (const mx of mxRecords)
        for (const p of providers)
          for (const { re, signal } of (p.mxPatterns || []))
            if (re.test(mx)) allSig[p.id][signal] = true;

      // NS pattern matching — vanity NS is a medium-confidence signal
      for (const nsHost of nsRecords) {
        for (const { re, signal, pid } of NS_PATTERNS) {
          if (re.test(nsHost) && allSig[pid] && signal in allSig[pid])
            allSig[pid][signal] = true;
        }
        // Per-provider nsPatterns hook (optional)
        for (const p of providers)
          for (const { re, signal } of (p.nsPatterns || []))
            if (re.test(nsHost)) allSig[p.id][signal] = true;
      }

      // TXT record matching (per-provider txtPatterns hook)
      for (const rec of txtRecords)
        for (const p of providers)
          for (const { re, signal } of (p.txtPatterns || []))
            if (re.test(rec)) allSig[p.id][signal] = true;

      // Stamp TTL signals on all providers
      for (const p of providers) {
        allSig[p.id].dnsShortTtl     = shortTtl;
        allSig[p.id].dnsVeryShortTtl = veryShortTtl;
      }
      // Store nsRecords on the first provider's bag so Phase 5 can read them
      // for DNS-provider identification without a second lookup.
      if (providers[0]) allSig[providers[0].id].nsRecords = nsRecords;
    }),

    // A1: HTTPS DNS record — ECH key, ALPN, IP hints (RFC 9460)
    probeHttpsRecord(domain).then(hr => {
      if (hr) {
        // ECH present → strong Cloudflare signal (they pioneered ECH deployment)
        if (hr.ech && allSig['cloudflare']) allSig['cloudflare'].echPresent = true;
        // h3/h2 ALPN hints corroborate HTTP/3-capable providers
        if (hr.alpn.includes('h3')) {
          for (const id of ['cloudflare','google','fastly','cloudfront'])
            if (allSig[id]) allSig[id].quicH3Hint = true;
        }
        // Store on first provider's bag for result export
        if (providers[0]) allSig[providers[0].id]._httpsRecord = hr;
      }
    }),

    // A4: SPF + DMARC — email infra fingerprint
    probeSPFandDMARC(domain).then(sd => {
      if (providers[0]) allSig[providers[0].id]._spfDmarc = sd;
    }),

    // A5: Anycast divergence — query 3 resolvers, flag if IPs differ
    anyCastMap(domain).then(ac => {
      if (providers[0]) allSig[providers[0].id]._anycast = ac;
      // If IPs diverge across resolvers, it's a strong anycast (CDN) indicator
      if (ac.diverges) {
        for (const p of providers)
          if ('dnsShortTtl' in allSig[p.id]) allSig[p.id].anycastDivergence = true;
      }
    }),

    // Cookie scan
    (async () => {
      try {
        // Domain-scoped cookies (Domain attribute set, e.g. ".example.com")
        // plus host-only cookies (no Domain attribute — exact host match only).
        const [domainScoped, hostOnly] = await Promise.all([
          chrome.cookies.getAll({ domain: `.${domain}` }),
          chrome.cookies.getAll({ domain })
        ]);
        const seen = new Set();
        const cookies = [];
        for (const c of [...domainScoped, ...hostOnly]) {
          const key = `${c.name}|${c.domain}|${c.path}`;
          if (!seen.has(key)) { seen.add(key); cookies.push(c); }
        }
        for (const p of providers)
          if (p.extractCookies) p.extractCookies(cookies, allSig[p.id]);
      } catch {}
    })()
  ]);
  }

  // ── Phase 2: HTTP header + body (apex + www, or bare IP) ──
  // We skip www if its final URL is the same as apex (dedup redirect)
  const targets = isDirectIP
    ? [`https://${domain}`, `http://${domain}`]
    : domain.startsWith('www.')
      ? [`https://${domain}`]
      : [`https://${domain}`, `https://www.${domain}`];
  const timings    = [];
  let   lastFinalUrl = null;
  let   lastResponseHeaderNames = null;

  for (let i = 0; i < targets.length; i++) {
    const url = targets[i];
    progress({ pct: 18 + i * 14, activity: `Fetching ${url}…` });

    try {
      const t0  = performance.now();
      const res = await fetchT(url, {
        redirect: 'follow',
        cache: 'no-store',
        // Send a realistic browser-like Accept to avoid serving bot-deflection pages
        headers: {
          'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.5',
        }
      });
      timings.push(performance.now() - t0);

      // Dedup: skip if redirect chain leads to same final URL
      const finalUrl = res.url;
      if (finalUrl === lastFinalUrl) continue;
      lastFinalUrl = finalUrl;

      // Read body for 200, 403, 503; also 429 (rate-limit/challenge pages)
      let body = null;
      if ([200, 403, 429, 503].includes(res.status))
        body = await res.text().catch(() => null);

      // Common signals — extracted once and merged into every provider
      const common = extractCommonSignals(res, domain);
      for (const p of providers) {
        Object.assign(allSig[p.id], common);
        try { p.extract(res, body, allSig[p.id]); }
        catch { /* provider extractor must not crash the shared pass */ }
      }

      // Snapshot header NAMES (not values — values may contain secrets/
      // session data) from the FIRST successful response in this loop, for
      // later unknown-header detection. Headers is a live iterator tied to
      // this fetch's scope, so we capture it as a plain array now rather
      // than trying to re-read `res` after this loop ends.
      // NOTE: intentionally NOT gated on `i === 0` — if the apex-domain
      // fetch (index 0) throws (network error, timeout) and a later target
      // succeeds instead, we still want a header snapshot rather than
      // silently leaving unknownHeaders empty for the whole scan with no
      // indication why.
      if (!lastResponseHeaderNames) {
        lastResponseHeaderNames = [...res.headers.keys()];
      }
    } catch {}
  }

  // ── Phase 3: Provider-specific probes (bounded concurrency) ─
  const allProbes = providers.flatMap(p =>
    (p.probes || []).map(probe => ({ p, probe }))
  );
  progress({ pct: 48, activity: `Running ${allProbes.length} targeted probes…` });

  let done = 0;
  await runPooled(allProbes, PROBE_CONCURRENCY, async ({ p, probe }) => {
    try {
      const res = await fetchT(probe.url(domain), probe.opts || {}, PROBE_TIMEOUT_MS);
      if ((probe.validStatuses || [200]).includes(res.status))
        await probe.handler(res, allSig[p.id]);
    } catch {}
    done++;
    const pct = 48 + Math.round((done / Math.max(allProbes.length, 1)) * 36);
    progress({ pct: Math.min(pct, 84), activity: `Probing ${p.name}…` });
  });

  // ── Phase 4: Timing anomaly ───────────────────────────────
  // First-request latency spike relative to subsequent requests suggests
  // a challenge/JS-injection layer (common in Cloudflare, Imperva, DataDome)
  if (timings.length >= 2) {
    const first   = timings[0];
    const avgRest = timings.slice(1).reduce((a, b) => a + b, 0) / (timings.length - 1);
    const anomaly = first > avgRest * 1.8 && first > 300;
    if (anomaly) {
      for (const p of providers)
        if ('timingAnomaly' in allSig[p.id]) allSig[p.id].timingAnomaly = true;
    }
  }

  // ── Phase 4.5: IP cross-verification (PTR + RDAP) ────────
  // Independent evidence that doesn't rely on response headers, so it
  // corroborates (or contradicts) the header/cookie-based signals above.
  progress({ pct: 86, activity: `Cross-verifying ${resolvedIPs.length} IP(s) via PTR/RDAP…` });
  const ipEvidence = await buildIpEvidence(resolvedIPs, providers);
  for (const ip of resolvedIPs) {
    const ev = ipEvidence[ip];
    if (!ev) continue;
    for (const pid of ev.matchedProviders) {
      if (allSig[pid]) allSig[pid].ipEvidenceMatch = true;
    }
  }

  // ── Phase 5: Score ────────────────────────────────────────
  progress({ pct: 92, activity: `Scoring ${providers.length} providers…` });

  const results = {};
  // Build a lightweight raw-header snapshot for custom-provider scoring
  // (we keep it as a plain {header: value} object rather than a Headers instance
  // so it survives serialisation into result objects if needed).
  const headerSnapshot = {};
  for (const id of Object.keys(allSig)) {
    const s = allSig[id];
    if (typeof s === 'object') {
      for (const [k, v] of Object.entries(s)) {
        if (typeof v === 'string' && v) headerSnapshot[k.toLowerCase()] = v;
      }
    }
  }
  // Raw header values are stored under specific known keys; the below covers
  // the most common ones extracted in extractCommonSignals.
  const rawHdrKeys = ['viaHeader','xCacheHeader','serverHeader','cfRay','xAmzCfId','xVercelId','xNfRequestId'];
  for (const p of providers) {
    const s = allSig[p.id];
    for (const k of rawHdrKeys) if (s?.[k] && typeof s[k] === 'string') headerSnapshot[k] = s[k];
  }

  for (const p of providers) {
    let verdict;
    try   { verdict = p.score(allSig[p.id]); }
    catch { verdict = { score: 0, label: 'Unlikely', detected: false }; }
    const breakdown = verdict.score > 0 ? computeBreakdown(p, allSig[p.id], verdict.score) : [];
    results[p.id] = { signals: allSig[p.id], verdict, breakdown, decay: decayInfoFor(p.id) };
  }

  // ── Custom provider scoring (declarative rules, no eval) ──────
  const customDefs = await getCustomProviders();
  const customResults = {};
  for (const def of customDefs) {
    const cname = Object.values(allSig).find(s => s?.cname)?.cname || null;
    const verdict = scoreCustomProvider(def, cname, headerSnapshot);
    customResults[def.id] = { def, verdict };
  }

  // ── B6: DNS-provider fingerprint — shown in results but NOT mixed into
  // CDN/WAF scoring because they're independent infrastructure layers.
  const dnsProvider = identifyDnsProvider(
    // nsRecords are collected in doHLookup() and flow through via the first
    // provider's signal bag (all providers share the same nsRecords).
    allSig[providers[0]?.id]?.nsRecords || []
  );

  // ── B2: Firefox TLS intel (if ambient listener captured it) ───
  const tlsIntel = tlsIntelByRequestId.get(`https://${domain}/`) || null;
  // Consume the entry so the map doesn't grow unbounded (one key per URL
  // visited) and so per-request cert metadata isn't retained longer than the
  // scan that actually uses it.
  tlsIntelByRequestId.delete(`https://${domain}/`);

  // ── Migration-conflict detection (improvement #15) ─────────
  // Fires when two or more non-overlapping providers are both detected at
  // medium-to-high confidence AND share no known joint-deployment pattern.
  // The simple version: look for (non-WAF-over-CDN) pairs, e.g. two CDNs.
  const detectedIds = Object.entries(results)
    .filter(([, v]) => v.verdict?.detected)
    .map(([id]) => id);
  const WAF_IDS = new Set(['imperva', 'sucuri', 'datadome', 'perimeterx', 'f5xc']);
  const cdn_detected = detectedIds.filter(id => !WAF_IDS.has(id));
  let migrationWarning = null;
  if (cdn_detected.length >= 2) {
    migrationWarning = {
      candidates: cdn_detected,
      note: `${cdn_detected.length} CDNs detected at once — check for an in-progress migration or CNAME misconfig.`
    };
  }

  // ── A1: layer-order inference, using the now-known detected set ───
  const layerChain = inferLayerChain(allSig[providers[0]?.id]?.viaHeader, detectedIds, id => id);

  // Pull out enrichment data stashed on the first provider's signal bag
  const _firstSig  = allSig[providers[0]?.id] || {};
  const httpsRecord = _firstSig._httpsRecord || null;
  const spfDmarc    = _firstSig._spfDmarc    || null;
  const anycast     = _firstSig._anycast      || null;

  // Automatic unknown-header detection (crowd-report upgrade) — only
  // meaningful once we know which providers were actually detected.
  const unknownHeaders = findUnknownHeaders(lastResponseHeaderNames, detectedIds);

  return {
    providers: results,
    customProviders: customResults,
    resolvedIPs,
    ipEvidence,
    isDirectIP,
    layerChain,
    dnsProvider,
    tlsIntel,
    migrationWarning,
    httpsRecord,   // A1 — ECH, ALPN, IPv4 hints from HTTPS RR
    spfDmarc,      // A4 — email infra (SPF provider + DMARC policy)
    anycast,       // A5 — multi-resolver IP divergence map
    unknownHeaders, // Crowd-report upgrade — headers not recognized by any provider
    scannedAt: new Date().toISOString()
  };
}

// ── B6: Badge — shows detected-provider count on the toolbar icon ──
async function updateBadge(result) {
  try {
    const count = Object.values(result?.providers || {}).filter(v => v.verdict?.detected).length;
    await chrome.action.setBadgeText({ text: count > 0 ? String(count) : '' });
    await chrome.action.setBadgeBackgroundColor({ color: count > 0 ? '#2ecc71' : '#4a5a70' });
  } catch {}
}

// ── D4: Threat-intel — recent CVEs mentioning a provider, via NVD's public
// CVE API (no key required at low volume; cached 24h locally to stay well
// under NVD's public rate limit and avoid hammering it on every popup open).
const CVE_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
async function fetchProviderCves(providerName) {
  const cacheKey = `cve_${providerName.toLowerCase().replace(/\s+/g, '_')}`;
  try {
    const { [cacheKey]: cached } = await chrome.storage.local.get(cacheKey);
    if (cached && Date.now() - cached.ts < CVE_CACHE_TTL_MS) return cached.data;
  } catch {}
  try {
    const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(providerName)}&resultsPerPage=8`;
    const res = await fetchWithRetry(url, {}, 10000);
    if (!res.ok) return { error: `NVD returned ${res.status}`, items: [] };
    const json = await res.json();
    const items = (json.vulnerabilities || []).map(v => ({
      id: v.cve?.id,
      published: v.cve?.published,
      summary: (v.cve?.descriptions || []).find(d => d.lang === 'en')?.value?.slice(0, 220) || ''
    }));
    const data = { items, fetchedAt: Date.now() };
    await chrome.storage.local.set({ [cacheKey]: { ts: Date.now(), data } });
    return data;
  } catch (e) { return { error: e.message || 'lookup failed', items: [] }; }
}

// ── D2: Crowd-sourced signature reporting — OPT-IN ONLY, disabled unless
// the person both flips the toggle AND supplies their own deployed
// endpoint (see /worker/README.md). We never send domain, IP, or any
// per-scan identifying data — only "this provider emitted a header we
// don't recognize", which is the minimum needed to spot new signatures.
const SETTINGS_KEY = 'app_settings';
const DEFAULT_SETTINGS = {
  // Crowd reporting defaults to OFF — it sends the scanned domain off-device,
  // which is a real privacy trade-off, so it must be an explicit opt-in.
  // Note: the endpoint must include the /report path — maybeSubmitCrowdReport()
  // POSTs directly to whatever this string is, with no path appended, and the
  // Worker only accepts POST on /report (POST to / falls through to its 404).
  theme: 'system', crowdReportEnabled: false,
  crowdReportEndpoint: 'https://cdnwaf-crowd-signatures.minhvutanlaphanoi.workers.dev/report',
  // Optional bearer token, only needed if the deployed Worker sets AUTH_TOKEN.
  crowdReportToken: '',
  watchlistIntervalMin: 360, ambientModeEnabled: false,
  // D3: optional third-party threat-intel API keys (stored locally, never transmitted except to their respective APIs)
  shodanApiKey: '', censysApiId: '', censysApiSecret: '',
};
// In-memory mirror of settings. The ambient header listener calls getSettings()
// on every main-frame response; without this it would hit chrome.storage.local
// on every navigation. Invalidated on setSettings() (the only writer in the SW).
let _settingsCache = null;
async function getSettings() {
  if (_settingsCache) return _settingsCache;
  try {
    const { [SETTINGS_KEY]: s } = await chrome.storage.local.get(SETTINGS_KEY);
    const merged = { ...DEFAULT_SETTINGS, ...(s || {}) };
    // Self-heal a stored endpoint missing /report (see DEFAULT_SETTINGS comment
    // above) — this exact bug was hit in testing: the field looked filled in
    // and "Send report" showed success, but nothing ever reached the Worker.
    if (merged.crowdReportEndpoint) {
      const cleaned = merged.crowdReportEndpoint.trim().replace(/\/+$/, '');
      merged.crowdReportEndpoint = /\/report$/i.test(cleaned) ? cleaned : `${cleaned}/report`;
    }
    _settingsCache = merged;
    return merged;
  } catch { return DEFAULT_SETTINGS; }
}
async function setSettings(patch) {
  const next = { ...(await getSettings()), ...patch };
  try { await chrome.storage.local.set({ [SETTINGS_KEY]: next }); } catch {}
  _settingsCache = next;
  return next;
}
async function maybeSubmitCrowdReport(providerId, unknownHeaderNames, domain) {
  if (!unknownHeaderNames.length) return { sent: false, reason: 'nothing-to-report' };
  const settings = await getSettings();
  // Reporting must be explicitly enabled AND have an endpoint. (The endpoint is
  // pre-filled by default, so the enabled check is what actually gates sending.)
  if (!settings.crowdReportEnabled) return { sent: false, reason: 'disabled' };
  if (!settings.crowdReportEndpoint) return { sent: false, reason: 'no-endpoint' };
  try {
    const headers = { 'Content-Type': 'application/json' };
    if (settings.crowdReportToken) headers['Authorization'] = `Bearer ${settings.crowdReportToken}`;
    const res = await fetchT(settings.crowdReportEndpoint, {
      method: 'POST',
      headers,
      // domain is included deliberately (as of v9.5.9) so a report saying
      // "saw header X on Cloudflare" can be cross-checked against other
      // reports of the same header on *different* domains — a header
      // appearing across many unrelated domains that all detect the same
      // provider is real evidence it's actually that provider's signal,
      // versus one that only ever shows up for a single domain (much more
      // likely to just be that domain's own application header). This is
      // a real, disclosed privacy trade-off — see the Settings copy and
      // worker/README.md, both updated to say so plainly rather than the
      // previous (now-inaccurate) "never your domain" claim.
      body: JSON.stringify({ providerId, unknownHeaderNames, domain, engineVersion: ENGINE_VERSION })
    }, 5000);
    // Report the real outcome so the UI can stop claiming success on failure.
    return res.ok ? { sent: true } : { sent: false, reason: `http-${res.status}` };
  } catch {
    return { sent: false, reason: 'network' };
  }
}

// ── Crowd-report feedback loop: read back what others have reported ──
// Purely informational. Reports are user-submitted and unverified (and the
// Worker may require an AUTH_TOKEN), so this data is shown to the person as
// "others also saw this" context only; it never feeds into detection scoring
// or verdicts. Cached in memory for 10 minutes per provider so opening a
// provider's detail view repeatedly doesn't hammer the Worker. Like writes,
// this read-back is gated on crowdReportEnabled — nothing is sent off-device
// unless the person has opted in.
const CROWD_REPORTS_CACHE_MS = 10 * 60 * 1000;
const _crowdReportsCache = new Map(); // providerId -> { ts, reports }

function crowdReportsBaseUrl(reportEndpoint) {
  // crowdReportEndpoint is the POST target and must end in /report (see
  // DEFAULT_SETTINGS / getSettings self-heal above); /reports (plural) is
  // a sibling route on the same Worker.
  return reportEndpoint.replace(/\/report\/?$/i, '');
}

async function fetchCrowdReports(providerId) {
  const cached = _crowdReportsCache.get(providerId);
  if (cached && Date.now() - cached.ts < CROWD_REPORTS_CACHE_MS) return cached.reports;

  const settings = await getSettings();
  // Gate the read-back on the SAME opt-in as writes. The endpoint is pre-filled
  // by default, so without this check merely opening a provider's detail view
  // would still GET the maintainer's Worker (leaking the user's IP + which
  // provider they're inspecting) even when reporting is OFF — contradicting the
  // "nothing is sent unless you enable it" promise.
  if (!settings.crowdReportEnabled || !settings.crowdReportEndpoint) return [];
  try {
    const base = crowdReportsBaseUrl(settings.crowdReportEndpoint);
    const headers = {};
    if (settings.crowdReportToken) headers['Authorization'] = `Bearer ${settings.crowdReportToken}`;
    const res  = await fetchWithRetry(`${base}/reports?provider=${encodeURIComponent(providerId)}`, { headers }, 6000);
    if (!res.ok) return [];
    const reports = await res.json();
    const list = Array.isArray(reports) ? reports : [];
    _crowdReportsCache.set(providerId, { ts: Date.now(), reports: list });
    return list;
  } catch { return []; }
}

// ── Diagnostics: one-shot health check across everything the extension
// depends on. Built for the same reason as the Test Connection button —
// figuring out "is X actually working" one piece at a time by trial and
// error is exactly the friction that motivated it; this runs every check
// in one pass instead.
async function runDiagnostics() {
  const results = [];

  // 1. Each DoH resolver — a quick, real query for a domain that's
  // essentially guaranteed to resolve and not to be blocked anywhere.
  for (const provider of DOH_PROVIDERS) {
    const start = Date.now();
    try {
      const url = `${provider}?name=cloudflare.com&type=A`;
      const res = await fetchT(url, { headers: { Accept: 'application/dns-json' } }, 6000);
      const ms = Date.now() - start;
      results.push(res.ok
        ? { name: `DoH: ${new URL(provider).hostname}`, ok: true, detail: `${ms}ms` }
        : { name: `DoH: ${new URL(provider).hostname}`, ok: false, detail: `HTTP ${res.status}` });
    } catch (err) {
      results.push({ name: `DoH: ${new URL(provider).hostname}`, ok: false, detail: err.message || 'unreachable' });
    }
  }

  // 2. IP-range cache freshness — reuses the same marker the daily alarm sets.
  try {
    const { ip_refresh_ts } = await chrome.storage.local.get('ip_refresh_ts');
    if (!ip_refresh_ts) {
      results.push({ name: 'IP-range cache', ok: false, detail: 'Never refreshed yet' });
    } else {
      const ageHours = Math.round((Date.now() - ip_refresh_ts) / (60 * 60 * 1000));
      results.push({ name: 'IP-range cache', ok: ageHours < 48, detail: `Last refreshed ${ageHours}h ago` });
    }
  } catch (err) {
    results.push({ name: 'IP-range cache', ok: false, detail: err.message });
  }

  // 3. Storage read/write — a real round-trip, not just "did the API exist".
  try {
    const testKey = '__diagnostics_probe__';
    const testVal = String(Date.now());
    await chrome.storage.local.set({ [testKey]: testVal });
    const { [testKey]: readBack } = await chrome.storage.local.get(testKey);
    await chrome.storage.local.remove(testKey);
    results.push({ name: 'Local storage', ok: readBack === testVal, detail: readBack === testVal ? 'read/write OK' : 'value mismatch' });
  } catch (err) {
    results.push({ name: 'Local storage', ok: false, detail: err.message });
  }

  // 4. Crowd-report endpoint — only if the feature is actually on, since an
  // unreachable endpoint the person deliberately disabled isn't a problem.
  try {
    const settings = await getSettings();
    if (settings.crowdReportEnabled && settings.crowdReportEndpoint) {
      const base = crowdReportsBaseUrl(settings.crowdReportEndpoint);
      const start = Date.now();
      const headers = settings.crowdReportToken ? { Authorization: `Bearer ${settings.crowdReportToken}` } : {};
      const res = await fetchT(base, { headers }, 8000);
      results.push({ name: 'Crowd-report Worker', ok: res.ok, detail: res.ok ? `HTTP ${res.status}, ${Date.now() - start}ms` : `HTTP ${res.status}` });
    } else {
      results.push({ name: 'Crowd-report Worker', ok: true, detail: 'Skipped — reporting is off' });
    }
  } catch (err) {
    results.push({ name: 'Crowd-report Worker', ok: false, detail: err.message || 'unreachable' });
  }

  return results;
}

// The crowd-report feature only had value if people actually used it, and
// requiring someone to manually notice "hm, this header looks unfamiliar"
// and type a note is a high bar that mostly goes unused (this is likely
// why a real, already-deployed Worker endpoint sees so little traffic).
// This replaces that manual-noticing step with automatic detection: every
// response header is checked against a known-header list built from (a)
// standard HTTP/CDN headers and (b) every header name already referenced
// across all 26 provider files. Anything left over — but ONLY on domains
// where a provider was actually detected — is surfaced as a one-click
// "report this?" suggestion. Nothing is ever sent without the person
// clicking to confirm; this only removes the burden of having to notice
// and type the note by hand.
const STANDARD_HTTP_HEADERS = new Set([
  'date','content-type','content-length','connection','server','cache-control',
  'expires','last-modified','etag','vary','content-encoding','transfer-encoding',
  'set-cookie','location','content-disposition','content-language','content-range',
  'accept-ranges','age','allow','link','referrer-policy','strict-transport-security',
  'x-content-type-options','x-frame-options','x-xss-protection','access-control-allow-origin',
  'access-control-allow-methods','access-control-allow-headers','access-control-allow-credentials',
  'access-control-expose-headers','access-control-max-age','content-security-policy',
  'content-security-policy-report-only','permissions-policy','cross-origin-opener-policy',
  'cross-origin-embedder-policy','cross-origin-resource-policy','timing-allow-origin',
  'nel','report-to','alt-svc','via','x-cache','x-powered-by','x-request-id','x-correlation-id',
  'x-cache-hits','pragma','warning','upgrade','x-dns-prefetch-control','server-timing',
  'x-robots-tag','x-frame-options','x-ua-compatible','origin-trial','clear-site-data',
  // v9.5.20: common non-provider headers seen frequently in crowd reports —
  // filtered here so they don't generate redundant "unrecognized header"
  // report suggestions. None of these identify a CDN/WAF/edge provider.
  'priority','reporting-endpoints','speculation-rules','document-policy',
  'accept-ch','p3p','keep-alive','content-md5','x-client-ip','x-download-options',
  'charset','cross-origin-opener-policy-report-only','cross-origin-embedder-policy-report-only',
  'cross-origin-resource-policy-report-only','permissions-policy-report-only',
  'x-permitted-cross-domain-policies','x-ws-request-id','x-xss-protection','x-runtime',
  'x-reserved','x-served-by','x-timer','x-varnish','surrogate-control','surrogate-key',
]);
// Built once at module load by scanning every provider's known signal
// sources — cheap, and providers rarely change their header lists at runtime.
let KNOWN_PROVIDER_HEADERS_CACHE = null;
function buildKnownProviderHeaders() {
  if (KNOWN_PROVIDER_HEADERS_CACHE) return KNOWN_PROVIDER_HEADERS_CACHE;
  const known = new Set(STANDARD_HTTP_HEADERS);
  // Each provider file's extract() function references header names as
  // string literals passed to hR()/h()/res.headers.get()/res.headers.has().
  // We can't introspect function source safely/portably here, so instead
  // each provider declares its own header vocabulary via an optional
  // `knownHeaders` array — providers updated in this pass populate it;
  // providers that don't are simply not contributing to the known-list
  // (meaning their own headers might get flagged as "unknown", which is
  // a safe failure mode — worst case is an occasional redundant report).
  const providers = self.CDN_PROVIDERS || [];
  for (const p of providers) {
    for (const h of (p.knownHeaders || [])) known.add(h.toLowerCase());
  }
  KNOWN_PROVIDER_HEADERS_CACHE = known;
  return known;
}
function findUnknownHeaders(headerNames, detectedProviderIds) {
  if (!detectedProviderIds.length || !headerNames?.length) return [];
  const known = buildKnownProviderHeaders();
  const unknown = [];
  for (const name of headerNames) {
    const lower = name.toLowerCase();
    if (known.has(lower)) continue;
    if (/^(set-cookie|x-.*-request-id|x-request-id)$/i.test(lower)) continue;
    unknown.push(name);
  }
  return unknown;
}


// ── B9: Custom provider packs (local import, MV3-safe) ─────────
// MV3 forbids executing remotely-fetched code, so this is NOT a plugin
// system that runs arbitrary JS — it's a small declarative JSON schema
// (CNAME regex strings + simple header-presence checks + point values)
// that this same trusted, already-bundled code interprets. No eval(), no
// new Function(), no remote script loading. This is the realistic core of
// "let people add providers without an extension update" within MV3's
// rules — a discovery/sharing hub on top of it is a separate, bigger
// project (not built here; the crowd-report Worker could grow into one).
const CUSTOM_PROVIDERS_KEY = 'custom_providers';
function validateCustomProviderSchema(p) {
  if (!p || typeof p !== 'object') throw new Error('Not an object');
  if (!/^custom_[a-z0-9_]{1,30}$/.test(p.id || '')) throw new Error('id must match custom_[a-z0-9_]{1,30}');
  if (!p.name || typeof p.name !== 'string') throw new Error('Missing name');
  const cname = Array.isArray(p.cnamePatterns) ? p.cnamePatterns : [];
  const headers = Array.isArray(p.headerChecks) ? p.headerChecks : [];
  if (!cname.length && !headers.length) throw new Error('Need at least one cnamePattern or headerCheck');
  for (const c of cname) { if (typeof c.pattern !== 'string' || typeof c.points !== 'number') throw new Error('Bad cnamePattern entry'); new RegExp(c.pattern); }
  for (const h of headers) { if (typeof h.header !== 'string' || typeof h.points !== 'number') throw new Error('Bad headerCheck entry'); if (h.valuePattern) new RegExp(h.valuePattern); }
  return { id: p.id, name: String(p.name).slice(0, 60), color: /^#[0-9a-f]{6}$/i.test(p.color || '') ? p.color : '#94a3b8', cnamePatterns: cname.slice(0, 10), headerChecks: headers.slice(0, 15) };
}
async function getCustomProviders() {
  try { const { [CUSTOM_PROVIDERS_KEY]: list = [] } = await chrome.storage.local.get(CUSTOM_PROVIDERS_KEY); return list; }
  catch { return []; }
}
async function importCustomProvider(json) {
  try {
    const parsed = typeof json === 'string' ? JSON.parse(json) : json;
    const clean = validateCustomProviderSchema(parsed);
    const list = (await getCustomProviders()).filter(p => p.id !== clean.id);
    list.push(clean);
    await chrome.storage.local.set({ [CUSTOM_PROVIDERS_KEY]: list.slice(0, 25) });
    return { ok: true, provider: clean };
  } catch (e) { return { ok: false, error: e.message }; }
}
async function removeCustomProvider(id) {
  const list = (await getCustomProviders()).filter(p => p.id !== id);
  await chrome.storage.local.set({ [CUSTOM_PROVIDERS_KEY]: list });
  return list;
}
// Scores a custom provider against the SAME signal bag already gathered for
// the run (cname match flags + raw header access via a small res-shaped
// passthrough is not available post-hoc, so custom providers score off the
// CNAME the run already resolved plus a recorded raw-header snapshot taken
// during Phase 2 — see capturedHeadersForCustom in performScan).
function scoreCustomProvider(def, cname, headerSnapshot) {
  let n = 0;
  const hits = [];
  for (const c of def.cnamePatterns) {
    try { if (cname && new RegExp(c.pattern, 'i').test(cname)) { n += c.points; hits.push(`cname:${c.pattern}`); } } catch {}
  }
  for (const h of def.headerChecks) {
    const val = headerSnapshot?.[h.header.toLowerCase()];
    if (val === undefined) continue;
    try {
      if (!h.valuePattern || new RegExp(h.valuePattern, 'i').test(val)) { n += h.points; hits.push(`header:${h.header}`); }
    } catch {}
  }
  n = Math.min(n, 100);
  return { score: n, label: n >= 50 ? `Possible ${def.name}` : n >= 20 ? `Weak ${def.name} indicators` : 'Unlikely', detected: n >= 20, hits };
}

// ── B5: Share / import a scan as a compact code (not a universal link) ──
// chrome-extension://<id>/... URLs only work for someone who already has
// THIS install of the extension (extension IDs differ per machine unless
// published with a fixed key), so this is a copy/paste code, not a magic
// clickable link that works for anyone.
async function makeShareCode(result) {
  try {
    const json = JSON.stringify(result);
    if (typeof CompressionStream === 'function') {
      const stream = new Blob([json]).stream().pipeThrough(new CompressionStream('gzip'));
      const buf = await new Response(stream).arrayBuffer();
      const bytes = new Uint8Array(buf);
      let bin = ''; for (const b of bytes) bin += String.fromCharCode(b);
      return 'gz1:' + btoa(bin);
    }
    return 'raw1:' + btoa(unescape(encodeURIComponent(json)));
  } catch (e) { return null; }
}
async function decodeShareCode(code) {
  if (!code || typeof code !== 'string') throw new Error('Empty code');
  const [tag, payload] = code.split(':');
  if (!payload) throw new Error('Malformed code');
  const bin = atob(payload);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  if (tag === 'gz1') {
    if (typeof DecompressionStream !== 'function') throw new Error('This browser cannot decompress gz1 codes');
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
    const text = await new Response(stream).text();
    return JSON.parse(text);
  }
  if (tag === 'raw1') return JSON.parse(decodeURIComponent(escape(bin)));
  throw new Error('Unknown code format');
}

// ── B6: DNS-provider fingerprint — separate from CDN/WAF detection.
// Looks at NS records to identify the authoritative DNS provider, which is
// frequently a different company than whatever fronts the HTTP traffic.
const DNS_PROVIDER_PATTERNS = [
  { re: /\.ns\.cloudflare\.com$/,        name: 'Cloudflare DNS' },
  { re: /awsdns-.*\.(org|com|net|co\.uk)$/, name: 'Amazon Route 53' },
  { re: /\.domaincontrol\.com$/,         name: 'GoDaddy DNS' },
  { re: /\.azure-dns\.(com|net|org|info)$/, name: 'Azure DNS' },
  { re: /\.googledomains\.com$/,         name: 'Google Domains DNS' },
  { re: /\.ns\.cloud\.google\.com$/,     name: 'Google Cloud DNS' },
  { re: /\.dnsmadeeasy\.com$/,           name: 'DNS Made Easy' },
  { re: /\.nsone\.net$/,                 name: 'NS1' },
  { re: /\.dynect\.net$/,                name: 'Oracle Dyn' },
  { re: /\.digitalocean\.com$/,          name: 'DigitalOcean DNS' },
  { re: /\.namecheaphosting\.com$/,      name: 'Namecheap DNS' },
  { re: /\.vnpt\.vn$/i,                  name: 'VNPT DNS' },
  { re: /\.matbao\.net$/i,               name: 'Mat Bao DNS' },
  { re: /\.pavietnam\.vn$/i,             name: 'P.A Vietnam DNS' },
  { re: /\.inet\.vn$/i,                  name: 'Vietnix DNS' },
];
function identifyDnsProvider(nsRecords) {
  for (const ns of (nsRecords || [])) {
    for (const { re, name } of DNS_PROVIDER_PATTERNS) if (re.test(ns)) return name;
  }
  return null;
}

// ── B2: Firefox-only real TLS/cert intel via webRequest.getSecurityInfo().
// EXPERIMENTAL — feature-detected because this API does not exist on
// Chrome (no equivalent has shipped there as of this build; there is a
// 2025 W3C proposal, github.com/w3c/webextensions#882, to add one). On
// Chrome this whole block is simply inert. Requires "blocking" on
// onHeadersReceived, which itself requires the "webRequestBlocking"
// permission — declared in manifest.json but only meaningful on Firefox.
const tlsIntelByRequestId = new Map();
try {
  if (typeof browser !== 'undefined' && browser.webRequest && browser.webRequest.getSecurityInfo) {
    browser.webRequest.onHeadersReceived.addListener(
      async details => {
        try {
          const info = await browser.webRequest.getSecurityInfo(details.requestId, { certificateChain: true });
          if (info.state === 'secure' || info.state === 'weak') {
            tlsIntelByRequestId.set(details.url, {
              protocol: info.protocolVersion, cipher: info.cipherSuite,
              certSubject: info.certificates?.[0]?.subject || null,
              certIssuer: info.certificates?.[0]?.issuer || null,
              certSha256: info.certificates?.[0]?.fingerprint?.sha256 || null,
              ech: !!info.usedEch, weaknessReasons: info.weaknessReasons || [],
            });
            // Hard cap so a long-lived browser session can't accumulate an
            // unbounded map of per-URL TLS metadata (Map keeps insertion order,
            // so the oldest key is the first one).
            if (tlsIntelByRequestId.size > 500) {
              const oldest = tlsIntelByRequestId.keys().next().value;
              tlsIntelByRequestId.delete(oldest);
            }
          }
        } catch {}
        return {};
      },
      { urls: ['<all_urls>'] },
      ['blocking']
    );
  }
} catch { /* not Firefox, or permission unavailable — silently inert */ }

// ── B1: Passive ambient detection — OFF by default, opt-in in Settings.
// Read-only header observation (NOT "blocking" — no webRequestBlocking
// needed for this listener) across every request the browser makes, used
// to build a lightweight per-tab badge of detected providers without the
// person ever clicking "Scan". Results are heuristic-only (no DNS/cookie/
// probe corroboration like a real scan has) and are intentionally not
// merged into scan history — they're a hint, not a verdict.
// #1 (reliability upgrade): backed by chrome.storage.session instead of a
// module-scope Map, so per-tab ambient hints survive an MV3 service-worker
// restart (they still vanish on full browser close, matching the old
// lifetime). An in-memory mirror (_ambientByTab) keeps the hot path
// (one call per response header on every request) as fast as the old Map;
// persistence to storage.session is fire-and-forget so it never blocks
// the listener. hydrateAmbientByTab() lazily rehydrates the mirror from
// storage.session the first time it's needed after a SW restart.
let _ambientByTab = new Map(); // tabId -> Set(providerName)
let _ambientHydrated = false;
async function hydrateAmbientByTab() {
  if (_ambientHydrated) return;
  _ambientHydrated = true;
  try {
    const stored = await chrome.storage.session.get('ambientByTab');
    const obj = stored?.ambientByTab || {};
    _ambientByTab = new Map(Object.entries(obj).map(([k, v]) => [Number(k), new Set(v)]));
  } catch { /* storage.session unavailable — stay with empty in-memory mirror */ }
}
function persistAmbientByTab() {
  const obj = {};
  for (const [tabId, set] of _ambientByTab) obj[tabId] = [...set];
  chrome.storage.session.set({ ambientByTab: obj }).catch(() => {});
}
async function ambientHeadersListener(details) {
  try {
    const settings = await getSettings();
    if (!settings.ambientModeEnabled) return;
    if (details.tabId < 0) return;
    const hint = ambientGuessFromHeaders(details.responseHeaders || []);
    if (!hint) return;
    await hydrateAmbientByTab();
    const set = _ambientByTab.get(details.tabId) || new Set();
    set.add(hint);
    _ambientByTab.set(details.tabId, set);
    persistAmbientByTab();
    chrome.action.setBadgeText({ tabId: details.tabId, text: String(set.size) }).catch(() => {});
    chrome.action.setBadgeBackgroundColor({ tabId: details.tabId, color: '#1ed4ff' }).catch(() => {});
  } catch {}
}
function ambientGuessFromHeaders(headerList) {
  const h = name => (headerList.find(x => x.name.toLowerCase() === name)?.value || '');
  if (h('cf-ray') || /cloudflare/i.test(h('server'))) return 'Cloudflare';
  if (/^akamaighost/i.test(h('server'))) return 'Akamai';
  if (h('x-amz-cf-id')) return 'CloudFront';
  if (h('x-served-by') || /^varnish/i.test(h('server'))) return 'Fastly';
  if (h('x-iinfo')) return 'Imperva';
  if (h('x-azure-ref')) return 'Azure Front Door';
  if (h('x-vercel-id')) return 'Vercel';
  if (h('x-nf-request-id')) return 'Netlify';
  return null;
}
try {
  chrome.webRequest.onHeadersReceived.addListener(
    ambientHeadersListener,
    { urls: ['<all_urls>'], types: ['main_frame'] },
    ['responseHeaders']
  );
  chrome.tabs.onRemoved.addListener(async tabId => {
    await hydrateAmbientByTab();
    if (_ambientByTab.delete(tabId)) persistAmbientByTab();
  });
  chrome.tabs.onUpdated.addListener(async (tabId, info) => {
    if (info.status === 'loading') {
      await hydrateAmbientByTab();
      if (_ambientByTab.delete(tabId)) persistAmbientByTab();
      chrome.action.setBadgeText({ tabId, text: '' }).catch(() => {});
    }
  });
} catch { /* webRequest unavailable — ambient mode simply won't activate */ }

// (Duplicate Firefox TLS-intel webRequest.getSecurityInfo() listener
// removed here — it was byte-for-byte the same registration as the one
// above under "B2: Firefox-only real TLS/cert intel", just copy-pasted
// during an earlier round. Having both meant getSecurityInfo() ran twice
// per request on Firefox; the final tlsIntelByRequestId value was still
// correct since both wrote the same data, but it was double the work for
// no benefit.)

// ════════════════════════════════════════════════════════════════
// Round-3 additions: C1, A1, A2/A3, A4, A5
// ════════════════════════════════════════════════════════════════

// ── C1: Service-worker keep-alive — intentionally NONE ────────
// MV3 service workers are killed after ~30 s of inactivity, and it's
// tempting to add a short periodic alarm to "keep it alive." We don't:
//   • Since Chrome 120 the minimum alarms period is 30 s, so a sub-30 s
//     heartbeat is silently clamped anyway (the old 0.33-min alarm never
//     actually fired faster than 30 s).
//   • Chrome's 2026 guidance is explicit: let the service worker sleep;
//     keep-alive tricks waste memory/CPU all day.
//   • Active work already keeps the SW alive for free — every fetch() and
//     every extension-API call resets the ~30 s idle timer, so batch and
//     watchlist scans (which are network-bound) never abort mid-flight.
// The watchlist/IP-refresh/update alarms below use real (>=30 s) periods
// and are the only scheduled wake-ups the extension needs.

// ── A5 + Round-6: Multi-resolver anycast mapping, extended with
// DNS-blocking detection, ECS-leak detection, DNSSEC status, and a
// resolver speed race — all built on the same multi-resolver DoH
// infrastructure introduced for A5, since they all boil down to
// "ask several different resolvers the same question and compare."
//
// #1 DNS-blocking/censorship detector — compares a "no policy" resolver
//   (Cloudflare 1.1.1.1) against a resolver that actively filters/blocks
//   known-bad or policy-restricted domains (OpenDNS FamilyShield). If the
//   filtering resolver returns a different IP (typically a sinkhole/block
//   page IP) or NXDOMAIN while the neutral resolver resolves normally,
//   that's a real signal the domain is blocklisted at the DNS-policy layer
//   — independent of anycast/CDN routing differences. This is a DIAGNOSTIC
//   signal only ("is this domain DNS-blocked from this resolver's policy
//   perspective") — it does not attempt to bypass or route around any
//   block; it only reports what it observes.
// #2 EDNS Client Subnet (ECS) leak detector — Google's public DoH resolver
//   sends part of the querying client's IP as ECS to help authoritative
//   servers geo-route (documented default behavior); Cloudflare's resolver
//   does not send ECS by design (their stated privacy policy). If a CDN's
//   answer differs meaningfully between these two, the CDN is very likely
//   using ECS to route by client geography — meaning parts of a visitor's
//   real IP reach that CDN's authoritative DNS layer via ECS, which most
//   users are unaware of. We only observe and report the differing IP
//   sets; we never construct or forge an ECS value ourselves.
// #3 DNSSEC validation status — every DoH JSON response already includes
//   an "AD" (Authenticated Data) boolean flag per RFC 8484 / the DoH JSON
//   API convention; we were already fetching this data for A5 and simply
//   hadn't read this field. No new network cost.
// #4 Resolver speed race — before running the full multi-resolver
//   comparison, fire one lightweight query at all resolvers simultaneously
//   and note which answered first; used to order subsequent lookups by
//   observed latency in the current session (session-local, not persisted,
//   since resolver latency varies by network and time of day).
const ANYCAST_RESOLVERS = [
  { name: 'Cloudflare', url: 'https://cloudflare-dns.com/dns-query', kind: 'neutral', ecs: false },
  { name: 'Google',     url: 'https://dns.google/dns-query',         kind: 'neutral', ecs: true  },
  { name: 'Quad9',      url: 'https://dns.quad9.net/dns-query',      kind: 'security-filtered', ecs: false },
];
// A dedicated "actively filters/blocks by policy" resolver, kept separate
// from ANYCAST_RESOLVERS since its purpose (policy comparison) is distinct
// from anycast/geo-routing comparison. OpenDNS FamilyShield resolves
// blocked domains to a fixed sinkhole IP rather than NXDOMAIN, which is
// itself a useful, distinct signal from "resolution failed."
// FILTERING_RESOLVERS tried in order — if the first doesn't respond (even
// after dohAlt's own retries), fall back to the next before giving up
// entirely. Both are independently documented, real DoH endpoints for
// content-filtering DNS services (verified via each provider's own docs
// and independent third-party DoH-resolver lists, not guessed at).
const FILTERING_RESOLVERS = [
  { name: 'OpenDNS FamilyShield', url: 'https://doh.familyshield.opendns.com/dns-query' },
  { name: 'CleanBrowsing (Family filter)', url: 'https://family-filter-dns.cleanbrowsing.org/dns-query' },
];
const FILTERING_RESOLVER = FILTERING_RESOLVERS[0]; // kept for any other reference to the old single-resolver name
// Known-at-time-of-writing OpenDNS FamilyShield block-page IPs. IMPORTANT —
// verified via research (real nslookup examples from OpenDNS/Cisco support
// threads) that this list is NOT guaranteed stable over time, and that
// FamilyShield's behavior is itself inconsistent: one confirmed example
// showed a blocked domain correctly sinkholed to 146.112.61.106, while a
// DIFFERENT blocked domain on the same service returned an unrelated
// dial-up IP in India instead of any known sinkhole address. Because of
// this, a sinkhole-IP match is treated as a SECONDARY corroborating hint
// only — never the primary basis for "blocked: true" — and the UI always
// shows the "may be outdated" caveat. NXDOMAIN-mismatch (the resolver
// simply refusing to resolve at all) is the more reliable primary signal,
// since it doesn't depend on us maintaining an accurate, ever-changing IP list.
const OPENDNS_SINKHOLE_IPS_LAST_VERIFIED = '2026-07'; // bump when re-checked
const OPENDNS_SINKHOLE_IPS = new Set(['146.112.61.104', '146.112.61.105', '146.112.61.106', '146.112.61.107', '146.112.61.108', '146.112.61.110']);

async function dohAlt(resolverUrl, domain, retries = 2) {
  const url = `${resolverUrl}?name=${encodeURIComponent(domain)}&type=A`;
  let lastErr;
  for (let attempt = 0; attempt < retries; attempt++) {
    try {
      const res = await fetchT(url, { headers: { Accept: 'application/dns-json' } }, 6000);
      if (!res.ok) { lastErr = new Error(`HTTP ${res.status}`); continue; }
      const j = await res.json();
      return {
        ips: (j.Answer || []).filter(r => r.type === 1).map(r => r.data.trim()),
        ad: j.AD === true, // #3: DNSSEC Authenticated Data flag, already in every DoH response
        status: j.Status,  // 0 = NOERROR, 3 = NXDOMAIN (RFC 8484 status codes)
        ok: true,
      };
    } catch (e) {
      lastErr = e;
      if (attempt < retries - 1) await new Promise(r => setTimeout(r, 400));
    }
  }
  return { ips: [], ad: false, status: null, ok: false, error: true, errorDetail: lastErr?.message || 'unreachable' };
}

async function anyCastMap(domain) {
  // #4: race a tiny query against all resolvers first to see who's fastest
  // this session — informational only, not used to skip any resolver.
  const raceStart = Date.now();
  const raceResults = await Promise.allSettled(
    ANYCAST_RESOLVERS.map(r => dohAlt(r.url, domain).then(res => ({ resolver: r.name, ms: Date.now() - raceStart, res })))
  );
  const timed = raceResults.filter(r => r.status === 'fulfilled').map(r => r.value);
  timed.sort((a, b) => a.ms - b.ms);
  const fastestResolver = timed[0]?.resolver || null;

  const entries = timed.map(t => ({ resolver: t.resolver, ips: t.res.ips, ad: t.res.ad, ms: t.ms }));
  const allIps  = [...new Set(entries.flatMap(e => e.ips))];
  const diverges = allIps.length > 1 && entries.some(e =>
    JSON.stringify([...e.ips].sort()) !== JSON.stringify([...entries[0].ips].sort())
  );

  // #3: DNSSEC — true only if EVERY resolver that answered set the AD flag
  // (a single resolver saying AD=true without the others isn't reliable,
  // since AD reflects that specific resolver's own validation).
  const dnssecValidated = entries.length > 0 && entries.every(e => e.ad);

  // #2: ECS-leak — compare the ECS-sending resolver (Google) against a
  // non-ECS resolver (Cloudflare). A meaningfully different IP SET (not
  // just different order) suggests geo-routing keyed off the ECS-carried
  // partial client IP.
  const googleEntry     = entries.find(e => e.resolver === 'Google');
  const cloudflareEntry = entries.find(e => e.resolver === 'Cloudflare');
  let ecsLeakSuspected = false;
  if (googleEntry?.ips.length && cloudflareEntry?.ips.length) {
    const gSet = new Set(googleEntry.ips);
    const cSet = new Set(cloudflareEntry.ips);
    const overlap = [...gSet].filter(ip => cSet.has(ip)).length;
    ecsLeakSuspected = overlap === 0; // zero overlap = fully different edge set
  }

  return { entries, diverges, uniqueIps: allIps, dnssecValidated, ecsLeakSuspected, fastestResolver };
}

// #1: DNS-blocking/censorship detector — diagnostic only, reports what a
// policy-filtering resolver does differently from a neutral one. Never
// attempts to route around, bypass, or "fix" a detected block.
//
// Cached for 10 minutes per domain — repeated clicks on the same domain
// (e.g. re-checking after a moment) shouldn't re-fire two DoH round-trips
// every single time; the underlying DNS state doesn't change that fast.
const DNS_BLOCK_CACHE_TTL_MS = 10 * 60 * 1000;
const dnsBlockCache = new Map(); // domain -> { ts, result }

async function checkDnsBlocking(domain) {
  const cached = dnsBlockCache.get(domain);
  if (cached && Date.now() - cached.ts < DNS_BLOCK_CACHE_TTL_MS) {
    return { ...cached.result, fromCache: true };
  }

  try {
    const neutral = await dohAlt('https://cloudflare-dns.com/dns-query', domain);
    if (!neutral.ok) {
      return { checked: false, reason: `Cloudflare (${neutral.errorDetail || 'no response'}) did not respond after retrying.` };
    }

    // Try each filtering resolver in turn — if the first doesn't respond,
    // fall back to the next rather than failing the whole check. This is
    // the direct fix for "resolvers did not respond": previously there
    // was exactly one filtering resolver and no fallback at all, so any
    // transient issue with that one third-party service failed the
    // entire check with no recourse.
    let filtered = null, usedResolver = null;
    const failedAttempts = [];
    for (const resolver of FILTERING_RESOLVERS) {
      const attempt = await dohAlt(resolver.url, domain);
      if (attempt.ok) { filtered = attempt; usedResolver = resolver; break; }
      failedAttempts.push(`${resolver.name} (${attempt.errorDetail || 'no response'})`);
    }
    if (!filtered) {
      return { checked: false, reason: `Cloudflare responded, but every filtering resolver did not: ${failedAttempts.join(', ')}.` };
    }

    const neutralResolved  = neutral.status === 0 && neutral.ips.length > 0;
    const filteredResolved = filtered.status === 0 && filtered.ips.length > 0;
    // The known-sinkhole IP list is specifically OpenDNS FamilyShield's —
    // it isn't verified to apply to CleanBrowsing's different block-page
    // infrastructure, so only check it when OpenDNS is the one that
    // actually answered, not whichever resolver happened to respond.
    const filteredIsSinkhole = usedResolver === FILTERING_RESOLVERS[0]
      && filtered.ips.some(ip => OPENDNS_SINKHOLE_IPS.has(ip));

    let result;
    if (neutralResolved && !filteredResolved) {
      // PRIMARY signal: the filtering resolver flatly refuses to resolve
      // while a neutral one succeeds. This is the more reliable indicator —
      // it doesn't depend on us knowing every possible sinkhole IP, since
      // "no answer at all" is unambiguous regardless of what IP scheme
      // the filtering service currently uses internally.
      result = {
        checked: true, blocked: true, basis: 'nxdomain-mismatch', confidence: 'medium-high',
        detail: `${usedResolver.name} failed to resolve this domain while a neutral resolver succeeded normally — likely a policy-based DNS block.`,
      };
    } else if (neutralResolved && filteredResolved && filteredIsSinkhole) {
      // SECONDARY corroborating signal only. Research into real-world
      // FamilyShield behavior found this IP list is not guaranteed current
      // and the service doesn't always sinkhole consistently, so this is
      // presented as a weaker, explicitly-caveated hint, not a certainty.
      result = {
        checked: true, blocked: true, basis: 'sinkhole-ip-match', confidence: 'low-medium',
        detail: `${usedResolver.name} returned an IP (${filtered.ips.join(', ')}) matching a known block-page address as of ${OPENDNS_SINKHOLE_IPS_LAST_VERIFIED} — possible policy block, but this IP list can go stale and isn't a guaranteed match.`,
      };
    } else {
      result = { checked: true, blocked: false, detail: 'No DNS-policy blocking detected between a neutral resolver and a filtering resolver.' };
    }

    dnsBlockCache.set(domain, { ts: Date.now(), result });
    return result;
  } catch (e) {
    return { checked: false, reason: e.message || 'Lookup failed' };
  }
}

// ── A1: HTTPS DNS record (RFC 9460) ──────────────────────────
// HTTPS RR carries ECH public keys (→ Cloudflare signal), ALPN (h3/h2),
// and IP hints — all verifiable via DoH, zero TLS handshake needed.
async function probeHttpsRecord(domain) {
  try {
    const res = await fetchT(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=HTTPS`,
      { headers: { Accept: 'application/dns-json' } }, 6000
    );
    if (!res.ok) return null;
    const j = await res.json();
    const answers = (j.Answer || []).filter(r => r.type === 65);
    if (!answers.length) return null;
    const raw = answers.map(a => a.data).join(' ');
    const echPresent = /\bech=/.test(raw);
    const alpnMatch  = raw.match(/alpn="([^"]+)"/);
    const alpn       = alpnMatch ? alpnMatch[1].split(',').map(s => s.trim()) : [];
    const ip4Match   = raw.match(/ipv4hint="([^"]+)"/);
    const ipv4hints  = ip4Match ? ip4Match[1].split(',').map(s => s.trim()) : [];
    return { ech: echPresent, alpn, ipv4hints, raw };
  } catch { return null; }
}

// ── A4: SPF + DMARC fingerprint ──────────────────────────────
const SPF_PROVIDERS = [
  { re: /include:_spf\.google\.com/,           name: 'Google Workspace' },
  { re: /include:spf\.protection\.outlook/,    name: 'Microsoft 365' },
  { re: /include:.*mimecast/,                  name: 'Mimecast' },
  { re: /include:.*proofpoint/,                name: 'Proofpoint' },
  { re: /include:.*sendgrid/,                  name: 'SendGrid' },
  { re: /include:.*mailchimp/,                 name: 'Mailchimp' },
  { re: /include:.*amazonses\.com/,            name: 'Amazon SES' },
  { re: /include:.*zoho/,                      name: 'Zoho Mail' },
  { re: /include:.*mailgun/,                   name: 'Mailgun' },
];
async function probeSPFandDMARC(domain) {
  const out = { spfProvider: null, dmarcPolicy: null, spfRaw: null };
  try {
    const [spf, dmarc] = await Promise.allSettled([
      doh(domain, 'TXT'), doh(`_dmarc.${domain}`, 'TXT')
    ]);
    const spfRec = (spf.value?.Answer || [])
      .map(r => r.data).find(d => /v=spf1/i.test(d));
    if (spfRec) {
      out.spfRaw = spfRec;
      for (const { re, name } of SPF_PROVIDERS)
        if (re.test(spfRec)) { out.spfProvider = name; break; }
    }
    const dmarcRec = (dmarc.value?.Answer || [])
      .map(r => r.data).find(d => /v=DMARC1/i.test(d));
    if (dmarcRec) {
      const pm = dmarcRec.match(/\bp=(\w+)/i);
      out.dmarcPolicy = pm ? pm[1] : 'present';
    }
  } catch {}
  return out;
}

// Assign now that loadCachedRanges() is defined. Any scan triggered before
// this resolves will correctly await it — no race condition possible because
// the first scan can only be triggered by a user action, which comes after
// the full script has been evaluated.
rangesReady = loadCachedRanges().catch(() => {});

// ════════════════════════════════════════════════════════════════
// Distributed probing via check-host.net public API
// Runs HTTP checks from real servers in ~50 countries, returns response
// headers + resolved IP + latency per node — reveals anycast routing
// and lets us see CDN edge headers from multiple geographic vantage points.
// Public, free, no auth. Capped to be a good API citizen.
// Docs: https://check-host.net/about/api
// ════════════════════════════════════════════════════════════════
// ════════════════════════════════════════════════════════════════
// Distributed probing via check-host.net public API
// Runs HTTP reachability checks from real servers in ~50 countries and
// returns per-node latency + HTTP status — reveals whether a domain is
// reachable/fast from different global vantage points. The public API
// does NOT expose response headers or a per-node resolved server IP for
// http checks (verified against https://check-host.net/about/api), so
// this is latency/reachability intelligence only — it does not attempt
// to extract CDN signals or confirm anycast from this data source.
// The extension's own multi-resolver DNS check (A5) remains the source
// for anycast confirmation.
// Public, free, no auth required. Capped to be a good API citizen.
// ════════════════════════════════════════════════════════════════
const CHECK_HOST_MAX_NODES = 12;
const CHECK_HOST_POLL_INTERVAL_MS = 2000;
const CHECK_HOST_MAX_POLLS = 5;

async function probeDistributed(domain) {
  // NOTE ON API CONTRACT (verified against check-host.net/about/api):
  //  - The initiating response field is `request_id`, NOT `request_token`.
  //    Using the wrong field name meant `token` was always undefined —
  //    that was the root cause of "No request token in response" errors.
  //  - `check-result/<id>` for an http check returns per-node arrays shaped
  //    [ok, response_time_seconds, status_message, http_code] — FOUR fields,
  //    not five. There is no response-headers string and no resolved-IP
  //    field in this endpoint's result. Earlier code assumed a 5th
  //    `headersStr` field existed and tried to parse CDN signals /
  //    X-Real-IP out of it — that data was never actually there, so all
  //    "cdnSignals"/"resolvedIp" output was silently empty even on success.
  //    That capability is removed here rather than left fabricating data;
  //    the node's OWN ip/asn/location (from `nodes`) is real and kept.
  let requestId, nodes;
  try {
    const init = await fetchWithRetry(
      `https://check-host.net/check-http?host=${encodeURIComponent(domain)}&max_nodes=${CHECK_HOST_MAX_NODES}`,
      { headers: { Accept: 'application/json' } }, 10000
    );
    if (!init.ok) {
      // check-host.net returns 403 with an x-deny-reason header for hosts
      // it refuses (their own abuse-prevention, not something we control).
      const denyReason = init.headers.get('x-deny-reason');
      return { error: denyReason ? `check-host.net rejected the request (${denyReason})` : `check-host.net returned HTTP ${init.status}` };
    }
    const j = await init.json();
    if (j.ok !== 1) return { error: 'check-host.net did not accept the check (ok != 1 in response)' };
    requestId = j.request_id;
    nodes = j.nodes || {};
  } catch (e) {
    // Distinguish "network/CORS failure" from other errors where possible —
    // a TypeError from fetch() with no further detail is the classic
    // fingerprint of a CORS rejection in a browser/extension context.
    const isCorsLike = e instanceof TypeError;
    return { error: isCorsLike
      ? 'Could not reach check-host.net — this may be blocked by CORS policy or network restrictions in your browser/extension environment.'
      : (e.message || 'Failed to reach check-host.net') };
  }
  if (!requestId) return { error: 'check-host.net response had no request_id' };

  let resultData = {};
  for (let poll = 0; poll < CHECK_HOST_MAX_POLLS; poll++) {
    await new Promise(r => setTimeout(r, CHECK_HOST_POLL_INTERVAL_MS));
    try {
      const res = await fetchWithRetry(`https://check-host.net/check-result/${requestId}`, { headers: { Accept: 'application/json' } }, 8000);
      if (!res.ok) continue;
      resultData = await res.json();
      const pending = Object.values(resultData).filter(v => v === null).length;
      if (pending === 0) break;
    } catch {}
  }

  const nodeResults = [];
  for (const [nodeId, result] of Object.entries(resultData)) {
    const nodeInfo = nodes[nodeId]; // [country_code, country_name, city, node_ip, asn]
    if (!nodeInfo) continue;
    const [countryCode, countryName, city, nodeIp, asn] = nodeInfo;

    if (!result || !result[0]) {
      nodeResults.push({ nodeId, country: countryName || countryCode, city, nodeIp, asn, status: 'pending' });
      continue;
    }
    // Real shape: [ok(1|0), response_time_seconds, status_message, http_code]
    const [ok, responseTimeSec, statusMessage, httpCode] = result[0];
    nodeResults.push({
      nodeId, country: countryName || countryCode, city, nodeIp, asn,
      status: ok === 1 ? 'ok' : 'fail',
      httpCode: httpCode ?? null,
      statusMessage: statusMessage || null,
      latencyMs: typeof responseTimeSec === 'number' ? Math.round(responseTimeSec * 1000) : null,
    });
  }

  return {
    domain, nodeResults,
    totalNodes: nodeResults.length,
    okNodes: nodeResults.filter(r => r.status === 'ok').length,
    // Anycast/CDN-signal detection via this API is not possible — see note
    // above. The extension's own DNS-based anycast check (A5, multi-resolver)
    // remains the reliable source for that; this probe is latency/reachability
    // intelligence from real global vantage points, nothing more.
  };
}

// ════════════════════════════════════════════════════════════════
// ASN / org lookup via ipinfo.io (free tier)
// ════════════════════════════════════════════════════════════════
// (queryASN + asnCache removed — dead code, unreachable from any UI, and
// redundant with the RDAP-based org/ASN lookup already used in the live
// scan path around rdap.org/ip/... above.)

// ════════════════════════════════════════════════════════════════
// Round-5: net-new ideas (#3, #4, #5, #7, #8, #9, #10, #11)
// #1 (JA4H) and #2 (passive TCP timing) were dropped after research —
// both measure the CLIENT's fingerprint as seen by a server, which is
// backwards for what this extension does (it IS the client). Browser JS
// also has no access to raw TCP/HTTP2-frame data (SETTINGS, WINDOW_UPDATE,
// PRIORITY) — that requires packet capture, outside what fetch() exposes.
// No safe/valid substitute exists inside a browser extension's JS sandbox,
// so both are omitted rather than faked.
// ════════════════════════════════════════════════════════════════

// ── CDN status-page correlation ────────────────────────────
// When a watchlist diff looks like a provider change, check whether that
// provider is having a known outage — avoids false "they migrated!" alarms
// when it's really "Cloudflare is down right now".
const CDN_STATUS_PAGES = {
  cloudflare: 'https://www.cloudflarestatus.com/api/v2/status.json',
  fastly:     'https://status.fastly.com/api/v2/status.json',
  akamai:     'https://www.akamaistatus.com/api/v2/status.json',
  vercel:     'https://www.vercel-status.com/api/v2/status.json',
  netlify:    'https://www.netlifystatus.com/api/v2/status.json',
  google:     'https://status.cloud.google.com/incidents.json',
};
async function checkProviderStatus(providerId) {
  const url = CDN_STATUS_PAGES[providerId];
  if (!url) return null;
  try {
    const res = await fetchWithRetry(url, {}, 6000);
    if (!res.ok) return null;
    const data = await res.json();
    if (data.status) { // Statuspage.io format
      return { indicator: data.status.indicator, description: data.status.description };
    }
    if (Array.isArray(data)) { // Google Cloud incidents format
      const active = data.filter(i => !i.end);
      return { indicator: active.length ? 'incident' : 'none', description: active[0]?.external_desc || 'No active incidents' };
    }
    return null;
  } catch { return null; }
}

// ── Shareable "infrastructure fingerprint" string ─────────
// A compact, JA4-style human-readable string summarizing the whole scan —
// meant to be pasted in chat/tickets for quick comparison, not a security
// hash. Format: CDNW1_<providers>_<dns>_<ech><anycast>_<layers>
function buildFingerprintString(result) {
  const detected = Object.entries(result.providers || {})
    .filter(([, v]) => v.verdict?.detected)
    .sort((a, b) => b[1].verdict.score - a[1].verdict.score)
    .map(([id]) => id.slice(0, 4)).join('.');
  const dns = result.dnsProvider ? result.dnsProvider.replace(/[^a-zA-Z0-9]/g, '').slice(0, 6).toLowerCase() : 'unk';
  const ech = result.httpsRecord?.ech ? 'e1' : 'e0';
  const any = result.anycast?.diverges ? 'a1' : 'a0';
  const layers = result.layerChain?.chain?.length || 0;
  return `CDNW1_${detected || 'none'}_${dns}_${ech}${any}_L${layers}`;
}

// ── #11: Wayback Machine historical cross-check ────────────────
// Queries the CDX API (public, free, no key) to see how far back archive.org
// has snapshots for this domain — useful context for how long infrastructure
// has been observable, well beyond this extension's own local history.
async function queryWaybackHistory(domain) {
  try {
    const res = await fetchWithRetry(
      `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}&output=json&limit=5&from=1996&collapse=timestamp:4`,
      {}, 8000
    );
    if (!res.ok) return null;
    const rows = await res.json();
    if (!Array.isArray(rows) || rows.length < 2) return null; // first row is the header
    const dataRows = rows.slice(1);
    const first = dataRows[0];
    const timestamps = dataRows.map(r => r[1]);
    return {
      firstSnapshot: first[1], // YYYYMMDDhhmmss
      totalSnapshotsSampled: dataRows.length,
      earliestYear: first[1]?.slice(0, 4),
      sampleTimestamps: timestamps,
    };
  } catch { return null; }
}

// ════════════════════════════════════════════════════════════════
// Round 7 — declutter-driven improvements
// (v9.5.0 cleanup: #1 adaptive density, #3 baseline comparison, #5 flag-for-
// review, #7 bookmarks/tabs batch source, #9 weekly digest, #14 auto-suggest
// rule, and #15 watchlist dashboard were all removed — each added real
// complexity for a feature that saw little practical use or duplicated
// something already covered elsewhere (Pin already covers "mark this
// domain"; Timeline already covers "what changed"; watchlist notifications
// already fire in real time). #6 below is kept — genuinely useful.)
// ════════════════════════════════════════════════════════════════

// ── #6: Preview a custom-provider rule against scan history ────
// Runs a draft rule (not yet saved) against every locally-stored snapshot
// to show what WOULD have matched, so a rule can be tuned before being
// added for real — catches "this rule is way too broad" before it pollutes
// every future scan.
async function previewCustomRule(draftRule) {
  try {
    const clean = validateCustomProviderSchema(draftRule); // reuse existing validator
    const allKeys = await chrome.storage.local.get(null);
    const snapshotEntries = Object.entries(allKeys).filter(([k]) => k.startsWith('snap_'));

    const matches = [];
    for (const [key, list] of snapshotEntries) {
      const domain = key.replace(/^snap_/, '');
      const latest = list[0]; // most recent snapshot for this domain
      if (!latest) continue;
      const cname = latest.result?.providers?.[Object.keys(latest.result.providers)[0]]?.signals?.cname || null;
      // headerSnapshot isn't stored historically (only live scans capture
      // raw headers) — preview is CNAME-only for historical data, which is
      // disclosed in the returned note so it isn't mistaken for a full match.
      const scored = scoreCustomProvider(clean, cname, {});
      if (scored.score > 0) matches.push({ domain, score: scored.score, hits: scored.hits });
    }
    return { ok: true, provider: clean, matches, note: 'Historical preview only checks CNAME (header snapshots aren\'t stored from past scans) — a live scan may match more broadly via headerChecks.' };
  } catch (e) { return { ok: false, error: e.message }; }
}

// ── Port listener (progress streaming) ───────────────────────
chrome.runtime.onConnect.addListener(port => {
  if (port.name !== 'scan') return;
  let dead = false;
  port.onDisconnect.addListener(() => { dead = true; });

  port.onMessage.addListener(async msg => {
    if (msg.action !== 'scan') return;
    const { domain, forceRefresh } = msg;

    if (!forceRefresh) {
      const cached = await getCached(domain);
      if (cached) {
        if (!dead) port.postMessage({ type: 'result', data: cached, cached: true });
        return;
      }
    }

    const emit = update => { if (!dead) port.postMessage({ type: 'progress', ...update }); };
    try {
      const result = await performScan(domain, emit);
      const diff = await diffAgainstHistory(domain, result); // before history is overwritten
      await setCached(domain, result);
      await addToHistory(domain, result);
      await saveSnapshot(domain, result); // D1: full snapshot for timeline diff
      await updateBadge(result);
      // Record for multi-tab correlation
      const tabId = port.sender?.tab?.id;
      if (tabId != null) await recordTabResult(tabId, domain, result);
      const tabCorrelation = await getTabCorrelation(domain);
      if (!dead) port.postMessage({ type: 'result', data: { ...result, tabCorrelation }, cached: false, diff });
    } catch (err) {
      if (!dead) port.postMessage({ type: 'error', message: err.message || 'Unknown error' });
    }
  });
});

// ── Legacy one-shot (fallback) ────────────────────────────────
chrome.runtime.onMessage.addListener((msg, _s, sendResponse) => {
  if (msg.action === 'scan') {
    (async () => {
      const r = await performScan(msg.domain, () => {});
      const diff = await diffAgainstHistory(msg.domain, r);
      await setCached(msg.domain, r);
      await addToHistory(msg.domain, r);
      await saveSnapshot(msg.domain, r); // D1
      await updateBadge(r);
      const tabCorrelation = await getTabCorrelation(msg.domain);
      return { ...r, tabCorrelation, diff };
    })()
      .then(r  => sendResponse(r))
      .catch(e => sendResponse({ error: e.message }));
    return true;
  }
  if (msg.action === 'getHistory') {
    getHistory().then(list => sendResponse({ history: list }));
    return true;
  }
  if (msg.action === 'clearHistory') {
    clearHistory().then(() => sendResponse({ ok: true }));
    return true;
  }
  if (msg.action === 'getPins') {
    getPins().then(list => sendResponse({ pins: list }));
    return true;
  }
  if (msg.action === 'togglePin') {
    togglePin(msg.domain).then(list => sendResponse({ pins: list }));
    return true;
  }
  if (msg.action === 'getCves') {
    fetchProviderCves(msg.providerName).then(data => sendResponse(data));
    return true;
  }
  if (msg.action === 'checkOriginLeak') {
    (async () => {
      const providers = self.CDN_PROVIDERS || [];
      const ranges = providers.filter(p => p.ipConfig?.v4 || p.ipConfig?.v6)
        .map(p => ({ v4: p.ipConfig.v4, v6: p.ipConfig.v6 }));
      // Use favicon-enhanced version so false-positives get flagged
      return checkOriginLeakWithFavicon(msg.domain, ranges);
    })().then(r => sendResponse(r)).catch(e => sendResponse({ error: e.message, findings: [] }));
    return true;
  }
  // #1: DNS-blocking/censorship check — on-demand, not run on every scan
  // (extra network round-trips to a second resolver aren't worth paying
  // for domains that clearly aren't blocked).
  if (msg.action === 'checkDnsBlocking') {
    checkDnsBlocking(msg.domain).then(r => sendResponse(r))
      .catch(e => sendResponse({ checked: false, reason: e.message }));
    return true;
  }
  if (msg.action === 'checkOnboarding') {
    chrome.storage.local.get('show_onboarding').then(r => sendResponse({ show: !!r.show_onboarding }));
    return true;
  }
  if (msg.action === 'dismissOnboarding') {
    chrome.storage.local.remove('show_onboarding').then(() => sendResponse({ ok: true }));
    return true;
  }
  if (msg.action === 'getSettings') {
    getSettings().then(s => sendResponse(s));
    return true;
  }
  if (msg.action === 'setSettings') {
    setSettings(msg.patch || {}).then(s => sendResponse(s));
    return true;
  }
  if (msg.action === 'warmCache') {
    // B2: offscreen document asks SW to warm IP ranges on startup
    rangesReady = loadCachedRanges().catch(() => {});
    sendResponse({ ok: true });
    return true;
  }
  if (msg.action === 'submitCrowdReport') {
    maybeSubmitCrowdReport(msg.providerId, msg.notes ? [msg.notes] : [], msg.domain)
      .then(result => sendResponse(result || { sent: false, reason: 'error' }));
    return true;
  }
  if (msg.action === 'runDiagnostics') {
    runDiagnostics().then(results => sendResponse({ results }));
    return true;
  }
  if (msg.action === 'testCrowdEndpoint') {
    (async () => {
      const endpoint = (msg.endpoint || '').trim();
      if (!endpoint) { sendResponse({ ok: false, message: 'No endpoint configured yet.' }); return; }
      try {
        const base = crowdReportsBaseUrl(endpoint);
        const start = Date.now();
        // GET the dashboard root rather than POSTing a real report — this
        // confirms the Worker is deployed and reachable without writing
        // any test data into real report storage.
        // Prefer the token typed into the field (msg.token) so "Test" validates
        // what the user is looking at; fall back to the saved one.
        const saved = await getSettings();
        const token = (msg.token != null ? msg.token : saved.crowdReportToken) || '';
        const headers = token ? { Authorization: `Bearer ${token}` } : {};
        const res = await fetchT(base || endpoint, { headers }, 8000);
        const ms = Date.now() - start;
        if (res.ok) {
          sendResponse({ ok: true, message: `Reachable — HTTP ${res.status} in ${ms}ms.` });
        } else {
          sendResponse({ ok: false, message: `Responded, but with HTTP ${res.status} — the Worker may not be deployed at this URL, or the path is wrong.` });
        }
      } catch (err) {
        sendResponse({ ok: false, message: `Unreachable — ${err.message || 'network error'}. Check the URL and that the Worker is actually deployed (wrangler deploy).` });
      }
    })();
    return true;
  }
  if (msg.action === 'getCrowdReports') {
    fetchCrowdReports(msg.providerId).then(reports => sendResponse({ reports }));
    return true;
  }
  if (msg.action === 'getUpdateStatus') {
    (async () => {
      const { [UPDATE_CHECK_KEY]: cached } = await chrome.storage.local.get(UPDATE_CHECK_KEY);
      // Serve the cached result immediately (set by the daily alarm / SW
      // startup check above) rather than making the popup wait on a live
      // GitHub fetch every time it opens.
      sendResponse(cached || { installedVersion: chrome.runtime.getManifest().version, updateAvailable: false });
    })();
    return true;
  }
  if (msg.action === 'getTabCorrelation') {
    getTabCorrelation(msg.domain).then(sendResponse);
    return true;
  }
  // (getAmbientResults removed — no UI ever called it; the ambient-mode
  // badge count itself is set directly by ambientHeadersListener() above
  // and doesn't depend on this handler. The underlying _ambientByTab /
  // chrome.storage.session state is still maintained for that badge.)
  if (msg.action === 'getWatchlist') {
    getWatchlist().then(list => sendResponse({ watchlist: list }));
    return true;
  }
  if (msg.action === 'toggleWatch') {
    toggleWatch(msg.domain).then(async list => {
      await ensureWatchlistAlarm();
      sendResponse({ watchlist: list });
    });
    return true;
  }
  if (msg.action === 'runWatchlistNow') {
    runWatchlistCheck().then(() => sendResponse({ ok: true }));
    return true;
  }
  if (msg.action === 'getCustomProviders') {
    getCustomProviders().then(list => sendResponse({ providers: list }));
    return true;
  }
  if (msg.action === 'importCustomProvider') {
    importCustomProvider(msg.json).then(res => sendResponse(res));
    return true;
  }
  if (msg.action === 'removeCustomProvider') {
    removeCustomProvider(msg.id).then(list => sendResponse({ providers: list }));
    return true;
  }
  if (msg.action === 'makeShareCode') {
    makeShareCode(msg.result).then(code => sendResponse({ code }));
    return true;
  }
  if (msg.action === 'decodeShareCode') {
    decodeShareCode(msg.code).then(result => sendResponse({ result }))
      .catch(e => sendResponse({ error: e.message }));
    return true;
  }
  // (getTimingData / injectAndGetTimingData removed — leftover handler for
  // the Core Web Vitals capture feature that was already cut in v9.5.0;
  // nothing in popup.js/batch.js/compare.js ever called it.)
  // D1: Full snapshot for infrastructure-diff timeline
  if (msg.action === 'getSnapshotHistory') {
    getSnapshotHistory(msg.domain).then(list => sendResponse({ snapshots: list }));
    return true;
  }
  // D3: Shodan/Censys lookup (user-supplied key)
  if (msg.action === 'queryThreatIntel') {
    queryThreatIntel(msg.ip, msg.provider).then(r => sendResponse(r))
      .catch(e => sendResponse({ error: e.message }));
    return true;
  }
  // Distributed probing (check-host.net) — 12 global vantage points
  if (msg.action === 'probeDistributed') {
    probeDistributed(msg.domain).then(r => sendResponse(r))
      .catch(e => sendResponse({ error: e.message }));
    return true;
  }
  // (queryASN handler removed along with the function — see above.)
  // CDN provider status-page check
  if (msg.action === 'checkProviderStatus') {
    checkProviderStatus(msg.providerId).then(r => sendResponse({ status: r }));
    return true;
  }
  // Wayback Machine historical cross-check
  if (msg.action === 'queryWaybackHistory') {
    queryWaybackHistory(msg.domain).then(r => sendResponse({ data: r }));
    return true;
  }
  // #6: Custom-rule preview against history
  if (msg.action === 'previewCustomRule') {
    previewCustomRule(msg.draftRule).then(r => sendResponse(r));
    return true;
  }
  // Shareable infrastructure fingerprint string
  if (msg.action === 'buildFingerprint') {
    try { sendResponse({ fingerprint: buildFingerprintString(msg.result) }); }
    catch (e) { sendResponse({ error: e.message }); }
    return true;
  }
  // (scanClipboardDomain removed — popup.js's scanFromClipboard() reads the
  // clipboard client-side and calls doScan() directly over the 'scan' port;
  // this parallel one-shot implementation was never actually invoked.)
});

const IP_REFRESH_ALARM = 'cdnwaf-ip-refresh';
chrome.alarms.create(IP_REFRESH_ALARM, { periodInMinutes: 24 * 60 });

// ── GitHub-based update checker ───────────────────────────────
// Chrome gives an extension no API to overwrite its own installed files —
// this is true even in unpacked/"Load unpacked" dev mode, so a Chrome
// extension can never truly self-update the way a Tampermonkey userscript
// can (@updateURL/@downloadURL). What IS achievable, and what this does:
// once a day, compare this repo's manifest.json on the `main` branch
// against the version actually installed, and if the repo is ahead, show
// a banner in the popup linking to the repo so the person can grab the
// new files and hit "Reload" in chrome://extensions themselves.
// No new manifest permission needed — <all_urls> in host_permissions
// already covers raw.githubusercontent.com.
const UPDATE_REPO_MANIFEST_URL = 'https://raw.githubusercontent.com/VuJohn123/CDNs_WAFs_Detector/main/Chrome_CDNs_WAFs_Detector/manifest.json';
const UPDATE_REPO_HTML_URL     = 'https://github.com/VuJohn123/CDNs_WAFs_Detector';
const UPDATE_CHECK_KEY = 'update_check_state';

function compareVersions(a, b) {
  // Returns >0 if a>b, 0 if equal, <0 if a<b. Handles "9.5.10" > "9.5.9"
  // correctly (plain string compare would get that backwards).
  const pa = String(a).split('.').map(n => parseInt(n, 10) || 0);
  const pb = String(b).split('.').map(n => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const diff = (pa[i] || 0) - (pb[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

async function checkForUpdate() {
  // Firefox installs from AMO already auto-update through Firefox's own
  // add-on manager — a "go grab it from GitHub" banner there would be
  // actively wrong (it's not even the same install path). This checker
  // only makes sense for the Chrome build, which is distributed via the
  // GitHub repo directly rather than the paid Chrome Web Store listing.
  if (typeof browser !== 'undefined') return { updateAvailable: false, ok: true, skipped: 'firefox-uses-amo' };
  const installedVersion = chrome.runtime.getManifest().version;
  try {
    const res = await fetchWithRetry(`${UPDATE_REPO_MANIFEST_URL}?_=${Date.now()}`, {}, 8000);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const remote = await res.json();
    const remoteVersion = String(remote.version || '');
    const state = {
      installedVersion,
      remoteVersion,
      updateAvailable: !!remoteVersion && compareVersions(remoteVersion, installedVersion) > 0,
      checkedAt: Date.now(),
      repoUrl: UPDATE_REPO_HTML_URL,
      ok: true,
    };
    await chrome.storage.local.set({ [UPDATE_CHECK_KEY]: state });
    return state;
  } catch {
    // Best-effort — keep whatever was last cached rather than erroring out
    // the popup; a GitHub hiccup shouldn't nag the user with a broken banner.
    const { [UPDATE_CHECK_KEY]: prev } = await chrome.storage.local.get(UPDATE_CHECK_KEY);
    return prev || { installedVersion, updateAvailable: false, ok: false };
  }
}

const UPDATE_CHECK_ALARM = 'cdnwaf-update-check';
chrome.alarms.create(UPDATE_CHECK_ALARM, { periodInMinutes: 24 * 60 });
checkForUpdate(); // also check once immediately on SW startup, not just on the daily alarm

// ── A4 improvement: scheduled watchlist re-scans ──────────────
chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === WATCHLIST_ALARM) runWatchlistCheck();
  if (alarm.name === IP_REFRESH_ALARM) {
    // Daily refresh of official CDN/edge-provider IP ranges (Cloudflare's
    // ips-v4/ips-v6, and any other provider that declares ipConfig.v4Url).
    // Runs on its own fixed cadence, independent of loadCachedRanges()'s
    // startup check, so it stays current even if the browser is left open
    // for long stretches without a service-worker restart in between.
    refreshAllIPRanges().then(() => chrome.storage.local.set({ ip_refresh_ts: Date.now() }));
  }
  if (alarm.name === UPDATE_CHECK_ALARM) checkForUpdate();
});
ensureWatchlistAlarm();

// ── B5: Right-click "Scan this domain/link" context menu ──────
chrome.runtime.onInstalled.addListener(details => {
  try {
    if (details.reason === 'install') {
      chrome.storage.local.set({ show_onboarding: true }).catch(() => {});
    }
    chrome.contextMenus.create({
      id: 'cdnwaf-scan-page',
      title: 'Scan this domain with CDN/WAF Detector',
      contexts: ['page']
    });
    chrome.contextMenus.create({
      id: 'cdnwaf-scan-link',
      title: 'Scan this link\u2019s domain with CDN/WAF Detector',
      contexts: ['link']
    });
  } catch {}
});
chrome.contextMenus.onClicked.addListener(async (info) => {
  try {
    const target = info.menuItemId === 'cdnwaf-scan-link' ? info.linkUrl : info.pageUrl;
    if (!target) return;
    const hostname = new URL(target).hostname;
    await chrome.storage.local.set({ pending_scan_domain: hostname });
    // openPopup() requires Chrome 99+ and a recent user gesture — a context
    // menu click satisfies that. Falls back silently (popup.js will also
    // pick up pending_scan_domain next time the popup is opened manually).
    if (chrome.action.openPopup) await chrome.action.openPopup();
  } catch {}
});

// ── C3: Keyboard commands ─────────────────────────────────────
chrome.commands.onCommand.addListener(async (command) => {
  if (command === 'open-side-panel') {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (chrome.sidePanel?.open) {
        // Chrome: side panel API
        if (tab?.windowId != null) await chrome.sidePanel.open({ windowId: tab.windowId });
      } else if (chrome.sidebarAction?.toggle) {
        // Firefox: sidebar_action is the equivalent persistent side UI
        await chrome.sidebarAction.toggle();
      }
    } catch {}
  }
  if (command === 'scan-clipboard') {
    // B3: Read clipboard, detect domain/IP, trigger scan and open popup
    // Note: clipboard access in SW requires a focused document — we store a
    // flag and let the popup/sidepanel read it on next open instead.
    await chrome.storage.local.set({ clipboard_scan_pending: true });
    try { if (chrome.action.openPopup) await chrome.action.openPopup(); } catch {}
  }
});

// ── B2: Offscreen document for cache warming (lazy, one-shot) ─
// Chrome 116+: an offscreen document can fetch + cache IP-range JSON while
// the SW is warm. It is NOT created at startup — an always-alive hidden page
// is exactly the "never sleeps, holds memory all day" anti-pattern Chrome's
// 2026 guidance warns against. Instead we warm it lazily, once, on the first
// real scan (see performScan), so users who never scan pay nothing. Gracefully
// absent on older Chrome or Firefox.
let _offscreenWarmed = false;
async function ensureOffscreenDocument() {
  if (_offscreenWarmed) return;            // one-shot per SW lifetime
  if (!chrome.offscreen) return;            // Chrome <116 or Firefox — skip
  _offscreenWarmed = true;
  try {
    const existing = await chrome.offscreen.hasDocument().catch(() => false);
    if (!existing) {
      await chrome.offscreen.createDocument({
        url: chrome.runtime.getURL('offscreen.html'),
        reasons: ['BLOBS'],
        justification: 'Warm IP-range cache on first scan to eliminate cold-start scan delay'
      });
    }
  } catch {} // non-fatal if offscreen not available
}

// ── B5: API mode docs anchor ──────────────────────────────────
// The onMessageExternal listener below accepts scan requests from pages
// listed in manifest.json > externally_connectable > matches.
// Default: empty array → nothing can connect. To enable:
//   1. Add your origin to manifest.json externally_connectable.matches
//   2. From your page: chrome.runtime.sendMessage(EXT_ID, {action:'scan',domain:'...'})
//   3. Response is the full performScan result JSON

// ── B4: Local "webhook" ───────────────────────────────────────
chrome.runtime.onMessageExternal.addListener((msg, _sender, sendResponse) => {
  if (msg?.action === 'scan' && msg.domain) {
    performScan(msg.domain, () => {})
      .then(r => sendResponse(r))
      .catch(e => sendResponse({ error: e.message }));
    return true;
  }
  sendResponse({ error: 'Unsupported action' });
});


// ════════════════════════════════════════════════════════════════
// D1: Full infrastructure snapshot — diff timeline
// Unlike addToHistory() which only stores detected[] provider IDs,
// snapshots store the FULL result object so callers can diff individual
// signals, scores, and HTTPS/anycast/SPF intel across time.
// ════════════════════════════════════════════════════════════════
const SNAPSHOT_KEY_PREFIX = 'snap_';
const MAX_SNAPSHOTS_PER_DOMAIN = 30;

async function saveSnapshot(domain, result) {
  const key = SNAPSHOT_KEY_PREFIX + domain;
  try {
    const { [key]: existing = [] } = await chrome.storage.local.get(key);
    existing.unshift({ ts: Date.now(), result });
    await chrome.storage.local.set({ [key]: existing.slice(0, MAX_SNAPSHOTS_PER_DOMAIN) });
  } catch {}
}
async function getSnapshotHistory(domain) {
  const key = SNAPSHOT_KEY_PREFIX + domain;
  try {
    const { [key]: list = [] } = await chrome.storage.local.get(key);
    return list;
  } catch { return []; }
}

// ════════════════════════════════════════════════════════════════
// D3: Threat intel — optional Shodan / Censys lookups
// Users bring their own API keys (stored in settings, never sent
// anywhere except the respective vendor's API). Both APIs are CORS-
// permissive from browser context, so fetch() works directly.
// ════════════════════════════════════════════════════════════════
async function queryThreatIntel(ip, provider) {
  const settings = await getSettings();
  const results  = {};

  // Shodan InternetDB (free, no key, CORS-open) — basic port/vuln info
  try {
    const res = await fetchT(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, {}, 8000);
    if (res.ok) results.shodanInternetDb = await res.json();
    else results.shodanInternetDb = null;
  } catch { results.shodanInternetDb = null; }

  // Shodan full API — requires user key
  if (settings.shodanApiKey) {
    try {
      const res = await fetchT(
        `https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?key=${encodeURIComponent(settings.shodanApiKey)}`,
        {}, 10000
      );
      results.shodan = res.ok ? await res.json() : { error: `HTTP ${res.status}` };
    } catch (e) { results.shodan = { error: e.message }; }
  }

  // Censys hosts API — requires API ID + secret
  if (settings.censysApiId && settings.censysApiSecret) {
    try {
      const auth = btoa(`${settings.censysApiId}:${settings.censysApiSecret}`);
      const res  = await fetchT(
        `https://search.censys.io/api/v2/hosts/${encodeURIComponent(ip)}`,
        { headers: { Authorization: `Basic ${auth}`, Accept: 'application/json' } }, 10000
      );
      results.censys = res.ok ? (await res.json())?.result : { error: `HTTP ${res.status}` };
    } catch (e) { results.censys = { error: e.message }; }
  }

  return results;
}

// Wire snapshot saving into the port and onMessage scan handlers
// (done below by patching: after addToHistory, also call saveSnapshot)

// ── #18: Multi-tab correlation ─────────────────────────────────
// Accumulates scan results for the same apex domain across different tabs
// so the popup can surface "Tab A got Cloudflare, Tab B got Fastly for
// the same domain" — indicates anycast routing variance by path/region.
// #1 (reliability upgrade): session-backed, same pattern as ambientByTab
// above — in-memory mirror for speed, chrome.storage.session as the
// durable copy that survives a service-worker restart mid-session.
let _tabResultsByDomain = new Map(); // apexDomain -> [{tabId, result}]
let _tabResultsHydrated = false;
async function hydrateTabResultsByDomain() {
  if (_tabResultsHydrated) return;
  _tabResultsHydrated = true;
  try {
    const stored = await chrome.storage.session.get('tabResultsByDomain');
    const obj = stored?.tabResultsByDomain || {};
    _tabResultsByDomain = new Map(Object.entries(obj));
  } catch { /* storage.session unavailable — stay with empty in-memory mirror */ }
}
function persistTabResultsByDomain() {
  chrome.storage.session.set({ tabResultsByDomain: Object.fromEntries(_tabResultsByDomain) }).catch(() => {});
}

// Common two-label public suffixes — without these, apexOf("a.example.co.uk")
// would wrongly return "co.uk" and mis-group multi-tab correlation.
const MULTI_PART_SUFFIXES = new Set([
  'co.uk','org.uk','gov.uk','ac.uk','me.uk','com.au','net.au','org.au',
  'co.nz','co.jp','co.kr','co.in','com.br','com.cn','com.vn','com.my',
  'co.za','com.sg','com.hk','com.tw','co.id','com.ph','com.tr','com.ua',
  'co.il','com.mx','com.ar','com.co','com.pe','co.th',
]);
function apexOf(domain) {
  const parts = domain.split('.');
  if (parts.length <= 2) return domain;
  const last2 = parts.slice(-2).join('.');
  if (MULTI_PART_SUFFIXES.has(last2) && parts.length >= 3) return parts.slice(-3).join('.');
  return last2;
}

async function recordTabResult(tabId, domain, result) {
  await hydrateTabResultsByDomain();
  const apex = apexOf(domain);
  const list = _tabResultsByDomain.get(apex) || [];
  const idx = list.findIndex(e => e.tabId === tabId);
  const entry = { tabId, domain, result, ts: Date.now() };
  if (idx >= 0) list[idx] = entry; else list.push(entry);
  // Keep at most 20 tab entries per apex domain, drop oldest first
  if (list.length > 20) list.splice(0, list.length - 20);
  _tabResultsByDomain.set(apex, list);
  persistTabResultsByDomain();
}

async function getTabCorrelation(domain) {
  await hydrateTabResultsByDomain();
  const apex = apexOf(domain);
  const list = _tabResultsByDomain.get(apex) || [];
  if (list.length < 2) return null;
  // Build a set of detected-provider-id sets per tab
  const tabSets = list.map(e => ({
    tabId: e.tabId, domain: e.domain, ts: e.ts,
    detected: new Set(Object.entries(e.result.providers || {})
      .filter(([, v]) => v.verdict?.detected).map(([id]) => id))
  }));
  // Check for variance: any two tabs disagreeing on at least one provider
  let hasVariance = false;
  for (let i = 0; i < tabSets.length; i++) {
    for (let j = i + 1; j < tabSets.length; j++) {
      const a = tabSets[i].detected, b = tabSets[j].detected;
      const diff = [...a].filter(id => !b.has(id)).concat([...b].filter(id => !a.has(id)));
      if (diff.length) { hasVariance = true; break; }
    }
    if (hasVariance) break;
  }
  return {
    apex, entryCount: list.length,
    tabs: tabSets.map(t => ({ tabId: t.tabId, domain: t.domain, ts: t.ts, detected: [...t.detected] })),
    hasVariance,
    note: hasVariance
      ? 'Different providers detected across tabs for the same apex domain — likely anycast routing variance (different PoPs or paths are being served differently).'
      : 'All tabs for this domain show the same provider set — consistent routing.'
  };
}

chrome.tabs.onRemoved.addListener(async tabId => {
  await hydrateTabResultsByDomain();
  let changed = false;
  for (const [apex, list] of _tabResultsByDomain) {
    const filtered = list.filter(e => e.tabId !== tabId);
    if (filtered.length !== list.length) {
      changed = true;
      if (filtered.length) _tabResultsByDomain.set(apex, filtered);
      else _tabResultsByDomain.delete(apex);
    }
  }
  if (changed) persistTabResultsByDomain();
});

// ── A5: Favicon-hash corroboration for origin-leak candidates ──
// Technique: compute a simple hash of the favicon bytes from the domain's
// canonical favicon path, then compare against the same path on any
// "possibly-leaking" subdomain found by checkOriginLeak(). Matching hash
// = high confidence same origin behind different IPs — massively cuts
// false-positives where a subdomain happens to resolve outside CDN ranges
// but is actually a totally separate service (e.g. a marketing subdomain
// hosted on a different provider by choice).
//
// We use mmh3 / FNV-1a (both royalty-free, implementable in a few lines)
// rather than a cryptographic hash — the goal is content fingerprinting, not
// collision resistance.
function fnv32a(buf) {
  let h = 0x811c9dc5;
  for (const b of new Uint8Array(buf)) { h ^= b; h = Math.imul(h, 0x01000193) >>> 0; }
  return h.toString(16).padStart(8, '0');
}
async function faviconHash(hostname) {
  const paths = ['/favicon.ico', '/favicon.png', '/apple-touch-icon.png'];
  for (const path of paths) {
    try {
      const res = await fetchT(`https://${hostname}${path}`, {}, 6000);
      if (!res.ok || !res.headers.get('content-type')?.includes('image')) continue;
      const buf = await res.arrayBuffer();
      if (buf.byteLength < 16) continue; // skip redirect/empty stubs
      return { path, hash: fnv32a(buf), size: buf.byteLength };
    } catch {}
  }
  return null;
}
async function checkOriginLeakWithFavicon(domain, knownProviderRanges) {
  const base = await checkOriginLeak(domain, knownProviderRanges);
  if (!base.findings.length) return base;
  const baseHash = await faviconHash(domain);
  const enriched = await Promise.all(base.findings.map(async f => {
    const fh = await faviconHash(f.host);
    const sameOrigin = baseHash && fh && baseHash.hash === fh.hash;
    return { ...f, faviconHash: fh?.hash || null, sameOrigin };
  }));
  return { ...base, findings: enriched, baseFaviconHash: baseHash?.hash || null };
}

// (C5 Resource Timing content-script injection removed — its only caller,
// getTimingData, was itself dead: no UI ever requested per-tab timing data.
// Core Web Vitals capture + third-party waterfall attribution was already
// removed in v9.5.0 cleanup — required manual "capture from current tab"
// with low practical usage relative to the code complexity involved.)

