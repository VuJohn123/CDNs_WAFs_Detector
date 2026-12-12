# SECURITY ASSESSMENT REPORT
## CDNs_WAFs_Detector — Chrome + Firefox MV3 Extension + Cloudflare Worker

**Report Date:** Sat Dec 12 2026  
**Assessed Version:** v9.5.35 (tag `v9.5.35`, commit `5a61b17`)  
**Authorized By:** Project owner (this engagement)  
**Assessment Type:** Authorized adversarial (red-team) code-level security assessment  
**Classification:** CONFIDENTIAL — Project owner only

---

## 1. EXECUTIVE SUMMARY

This assessment reviewed the CDNs_WAFs_Detector browser extension (Chrome + Firefox, Manifest V3) and its Cloudflare Worker backend (`crowd-signatures-worker.js`) from an adversarial perspective. The codebase is generally well-engineered with deliberate security controls: constant-time auth comparison, CSP `script-src 'self'`, opt-in crowd reporting with explicit user consent, `no-store` caching, `Referrer-Policy: no-referrer`, and a comprehensive automated test suite (3,152 assertions across 6 suites, all green).

**No critical vulnerabilities were confirmed.** The confirmed findings are medium-to-low severity and are largely architectural trade-offs documented in `SECURITY.md` rather than implementation bugs. The most significant risks are:

1. **Worker dashboard is public by default** — no `AUTH_TOKEN` means anyone who knows the Worker URL can list all crowd-reported domains.
2. **Per-isolate IP rate limiting is bypassable** — rotating Cloudflare isolates or spoofing `X-Forwarded-For` defeats the in-isolate rate limiter.
3. **Custom provider regexes lack ReDoS protection** — a malicious custom provider import could freeze the service worker.
4. **Overly broad `host_permissions: ["<all_urls>"]`** — necessary for scanning, but amplifies impact if the extension is otherwise compromised.

All findings, root causes, and remediation recommendations are detailed below. Confirmed findings are distinguished from theoretical concerns throughout.

---

## 2. ASSESSMENT SCOPE AND METHODOLOGY

### 2.1 In-Scope Components

| Component | Path | Role |
|-----------|------|------|
| Chrome extension | `Chrome_CDNs_WAFs_Detector/` | MV3 service worker, popup, sidepanel, batch, compare, provider detectors |
| Firefox extension | `FireFox_CDNs_WAFs_Detector/` | Byte-identical mirror of Chrome build (except `manifest.json`) |
| Crowd-signatures Worker | `Chrome_CDNs_WAFs_Detector/worker/crowd-signatures-worker.js` | Cloudflare Worker: report ingestion + dashboard |
| Worker docs | `worker-README.md`, `worker/README.md` | Deploy guidance |
| CI pipeline | `.github/workflows/ci.yml` | Tests, audit, web-ext lint, version check |
| Test suites | `test/*.js` | run-tests, background, worker, manifest, docs, perf |

### 2.2 Out-of-Scope

- Third-party services called by the extension (NVD API, check-host.net, Shodan, Censys, crt.sh, Cloudflare IPs, GitHub raw) — treated as untrusted external inputs.
- Live deployed Worker instance — not accessible; assessment is code-level only.
- Real user data — no access; synthetic data only.

### 2.3 Methodology

1. **Reconnaissance:** Mapped all 100+ source files, identified every network touchpoint, message handler, storage key, and external data sink.
2. **Static analysis:** Reviewed `background.js` (~2,980 lines), `popup.js` (~3,000 lines), `worker/crowd-signatures-worker.js` (~319 lines), all 100 provider files, manifests, and tests.
3. **Data-flow tracing:** Traced user-controlled input from settings → background → Worker, and from external APIs → renderer → DOM.
4. **Authentication/authorization review:** Examined `checkAuth()`, `onMessageExternal`, port listeners, and crowd-report gating.
5. **Input validation review:** Examined `validateCustomProviderSchema()`, `scoreCustomProvider()`, `ipOf()`, rate limiting, and body parsing.
6. **Test verification:** Ran `npm test` (all suites green) and `web-ext lint` (exit 0) to confirm baseline.
7. **Attack-chain modeling:** Combined low-severity findings into realistic exploitation scenarios.

### 2.4 Evidence Standard

- **Confirmed:** Verified by reading the actual source code; reproducible by inspection.
- **Theoretical / Unverified:** Plausible based on code structure but not confirmed by live testing (no deployed Worker to test against, no browser automation available).
- **No exploitation was attempted against third-party services or real users.**

---

## 3. ARCHITECTURE AND ATTACK SURFACE ANALYSIS

### 3.1 Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│  USER BROWSER (MV3 Extension)                                    │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────────┐ │
│  │ Popup /     │  │ Background  │  │ Ambient webRequest      │ │
│  │ Sidepanel   │  │ Service     │  │ listener (opt-in)       │ │
│  │ (HTML/JS)   │  │ Worker      │  │ (responseHeaders only)  │ │
│  └──────┬──────┘  └──────┬──────┘  └──────────────┬──────────┘ │
│         │                │                         │            │
│         └────────────────┴─────────────────────────┘            │
│                    chrome.runtime.sendMessage / onConnect        │
└─────────────────────────────────────────────────────────────────┘
                            │
                            │ (optional, opt-in)
                            ▼
┌─────────────────────────────────────────────────────────────────┐
│  CLOUDFLARE WORKER (crowd-signatures-worker.js)                 │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────────┐ │
│  │ GET /       │  │ POST /report│  │ GET /reports?provider=  │ │
│  │ Dashboard   │  │ Ingestion   │  │ Report retrieval        │ │
│  │ (HTML, CSP) │  │ (JSON)      │  │ (JSON)                  │ │
│  └──────┬──────┘  └──────┬──────┘  └─────────────────────────┘ │
│         │                │                         │            │
│         └────────────────┴─────────────────────────┘            │
│                    KV Namespace: REPORTS (provider:* keys)       │
└─────────────────────────────────────────────────────────────────┘
```

### 3.2 Attack Surface Inventory

| Surface | Entry Point | Trust Boundary | Controls |
|---------|-------------|----------------|----------|
| Extension popup/sidepanel | DOM rendering, `innerHTML` | User → Extension | `escHtml()`, CSP `script-src 'self'` |
| Background service worker | `chrome.runtime.onMessage`, `onConnect` port | Popup → SW | Message action dispatch (allowlist) |
| External message listener | `chrome.runtime.onMessageExternal` | Web page → SW | **No `externally_connectable` in manifest** (inert) |
| Ambient detection | `webRequest.onHeadersReceived` | All browser traffic → SW | Opt-in, `main_frame` only, responseHeaders only |
| Custom provider import | `importCustomProvider(msg.json)` | User → SW storage | `validateCustomProviderSchema()` |
| Crowd report submission | `POST /report` | Extension → Worker | JSON body cap (4 KB), field sanitization |
| Worker dashboard | `GET /` | Anyone → Worker | `AUTH_TOKEN` optional, per-isolate rate limit |
| Worker report retrieval | `GET /reports?provider=` | Anyone → Worker | `AUTH_TOKEN` optional, per-isolate rate limit |
| IP range refresh | `fetchT(provider.ips-v4/v6)` | Provider CDN → SW | No signature validation of IP list content |
| Threat intel | Shodan/Censys/NVD APIs | SW → Third-party APIs | User-supplied keys stored locally |
| Distributed probing | check-host.net API | SW → check-host.net | No auth, free public API |

### 3.3 Trust Boundaries

1. **User ↔ Extension:** The user types domains into the popup. This data stays local unless crowd reporting is explicitly enabled.
2. **Extension ↔ Worker:** Data flows only when the user opts in and configures an endpoint. Default endpoint is the project's Worker.
3. **Worker ↔ Public Internet:** The Worker is publicly reachable (unless protected by `AUTH_TOKEN` / WAF).
4. **Extension ↔ Third-party APIs:** NVD, check-host.net, Shodan, Censys, crt.sh — all treated as untrusted.

---

## 4. TESTING ACTIVITIES AND COVERAGE

| Activity | Method | Coverage | Result |
|----------|--------|----------|--------|
| Source code review | Manual line-by-line | All `.js` files, manifests, tests | Complete |
| Test suite execution | `npm test` | 6 suites, 3,152 assertions | All green |
| web-ext lint (Firefox) | `npx web-ext@latest lint` | AMO compliance | Exit 0 (0 errors) |
| Syntax check | `node --check` | All shipped `.js` | All pass |
| Build parity verification | Byte comparison | Chrome vs Firefox (except manifest) | Identical |
| Version single-source check | `sync-version.js --check` | package.json, lockfile, manifests, CHANGELOGs | In sync |
| Authentication flow review | Code tracing | `checkAuth()`, `onMessageExternal`, port listener | Complete |
| Input validation review | Code tracing | Custom provider schema, rate limiting, body parsing | Complete |
| XSS surface review | `innerHTML` audit | popup.js (~3,000 lines), batch.js, compare.js | escHtml() used consistently |
| Live exploitation | N/A | No deployed Worker target available | Not performed |

**Limitations:** No live Worker instance to test against; no browser automation framework available for end-to-end extension testing; no network-level testing (e.g., actual rate-limit bypass via isolate rotation).

---

## 5. CONFIRMED VULNERABILITIES

---

### C-1: Worker Dashboard Public by Default (`AUTH_TOKEN` unset)

**Severity:** Medium  
**CVSS 3.1:** 5.3 (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)  
**Status:** Confirmed — by code inspection

**Component:** `Chrome_CDNs_WAFs_Detector/worker/crowd-signatures-worker.js`, `checkAuth()` (lines 125–134)

**Root Cause:** `checkAuth()` returns `true` (allowing access) whenever `env.AUTH_TOKEN` is unset. The default deployment state has no `AUTH_TOKEN`, so the dashboard at `GET /` and report retrieval at `GET /reports` are publicly accessible to anyone who knows the Worker URL.

**Evidence (source):**
```javascript
function checkAuth(request, env) {
  if (!env || !env.AUTH_TOKEN) return true;  // <-- defaults to allow-all
  ...
}
```

**Impact:** Information disclosure. The dashboard lists every provider that has received reports, the number of reports, frequent notes, and (up to 3) distinct domains per note. An attacker who discovers the Worker URL can enumerate domains that users have scanned and reported, revealing infrastructure footprints.

**Exploitation Conditions:** Attacker must know the Worker URL. No authentication required.

**Remediation:** Require `AUTH_TOKEN` by default or make the dashboard require auth even when no token is configured (fail-closed). At minimum, document in `worker-README.md` that the dashboard is public unless `AUTH_TOKEN` is set (already partially documented in `SECURITY.md`).

---

### C-2: Per-Isolate IP Rate Limiting Is Bypassable

**Severity:** Medium  
**CVSS 3.1:** 4.3 (AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L)  
**Status:** Confirmed — by code inspection

**Component:** `Chrome_CDNs_WAFs_Detector/worker/crowd-signatures-worker.js`, `rateLimited()` (lines 31–44) and `fetch()` rate-limit check (lines 219–221)

**Root Cause:** The rate limiter uses a module-scope `Map` keyed by IP. Cloudflare Workers execute across many isolates globally; each isolate has its own `Map`. The 30-requests-per-minute limit applies per-isolate, not globally. An attacker can rotate through different Cloudflare isolates (by varying request origin/edge location) to multiply the effective request limit by the number of isolates.

**Evidence (source):**
```javascript
const rateBuckets = new Map(); // ip -> { count, resetAt }  // per-isolate!
// ...
function rateLimited(ip) {
  let b = rateBuckets.get(ip);  // only this isolate's Map
  ...
  return b.count > RATE_LIMIT;  // 30/min per isolate only
}
```

**Mitigating factor:** The optional native Rate Limiting binding (`env.RATE_LIMITER`) is account-wide and would fix this, but it is **not configured by default** and must be manually added to `wrangler.toml`.

**Impact:** An attacker can flood `POST /report` with fake crowd reports, polluting the dashboard with bogus provider signals and domain entries. Can also amplify GET / dashboard requests to increase KV read load.

**Remediation:** Make the native Rate Limiting binding the default (documented as required, not optional), or add a Durable Object-based global counter. At minimum, add a Cloudflare WAF rate-limiting rule in front of the Worker (already suggested in README but not mandatory).

---

### C-3: `X-Forwarded-For` Spoofing Bypasses IP-Based Rate Limiting

**Severity:** Low  
**CVSS 3.1:** 3.9 (AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N)  
**Status:** Confirmed — by code inspection

**Component:** `Chrome_CDNs_WAFs_Detector/worker/crowd-signatures-worker.js`, `ipOf()` (lines 48–51)

**Root Cause:** `ipOf()` trusts `CF-Connecting-IP` first, then falls back to `X-Forwarded-For`. When the Worker is invoked directly (not through Cloudflare's edge, or when `CF-Connecting-IP` is absent for any reason), an attacker can set an arbitrary `X-Forwarded-For` header to any value. By rotating `X-Forwarded-For` values, the attacker gets a fresh rate-limit bucket per request.

**Evidence (source):**
```javascript
function ipOf(request) {
  return request.headers.get('CF-Connecting-IP') ||
         request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() || 'unknown';
  //                          ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ spoofable
}
```

**Impact:** Combined with C-2, this makes the IP-based rate limiter trivially bypassable even from a single client, enabling report flooding and dashboard pollution.

**Remediation:** Do not fall back to `X-Forwarded-For` for rate limiting. Use only `CF-Connecting-IP` (set by Cloudflare edge and non-spoofable from outside), or fall back to `'unknown'` (which puts all direct-invoke traffic in one bucket).

---

### C-4: Custom Provider Regex Patterns Lack ReDoS Protection

**Severity:** Medium  
**CVSS 3.1:** 4.3 (AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:N/A:L)  
**Status:** Confirmed — by code inspection

**Component:** `Chrome_CDNs_WAFs_Detector/Chrome_CDNs_WAFs_Detector/background.js`, `validateCustomProviderSchema()` (lines 1569–1579) and `scoreCustomProvider()` (lines 1604–1619)

**Root Cause:** `validateCustomProviderSchema()` accepts user-supplied regex patterns (`c.pattern`, `h.valuePattern`) and validates only that they compile (`new RegExp(c.pattern)`). It does **not** check for catastrophic backtracking patterns (e.g., `(a+a+)+`, `([a-zA-Z]+)*$`). `scoreCustomProvider()` then executes these regexes against CNAME/header values during scans.

**Evidence (source):**
```javascript
for (const c of cname) {
  if (typeof c.pattern !== 'string' || typeof c.points !== 'number') throw ...;
  new RegExp(c.pattern);  // <-- only validates compilation, not ReDoS safety
}
```

**Impact:** If a user imports a malicious custom provider containing a ReDoS pattern, the service worker's event loop can be blocked during `scoreCustomProvider()`, freezing the extension (popups won't open, scans won't run) until the worker restarts.

**Exploitation Conditions:** The victim must explicitly import a custom provider (via `importCustomProvider`) containing a ReDoS pattern, then trigger a scan that matches the custom provider's CNAME/header checks.

**Remediation:** Add a ReDoS guard — either reject patterns with nested quantifiers / backreferences, or wrap regex execution with a timeout (not directly possible in sync regex; consider a safer matching approach or pattern allowlist).

---

### C-5: Overly Broad `host_permissions: ["<all_urls>"]`

**Severity:** Informational / Low (by design)  
**CVSS 3.1:** 2.4 (AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N)  
**Status:** Confirmed — manifest inspection

**Component:** `Chrome_CDNs_WAFs_Detector/manifest.json` (lines 20–22)

**Root Cause:** The extension requests `<all_urls>` host permission, granting it the ability to make network requests to any domain. This is required for the core scanning functionality (fetching arbitrary domains to inspect their response headers), but it is a powerful permission.

**Impact:** If the extension is compromised via any other vulnerability (e.g., supply chain, XSS in popup), the attacker gains full outbound network access from the extension's privileged context, allowing data exfiltration or internal network probing.

**Remediation:** This is inherent to the product's function (scanning arbitrary domains). No code change recommended, but document the risk and consider narrowing permissions if the feature set is ever reduced.

---

### C-6: User-Configurable Crowd Report Endpoint Enables Data Exfiltration

**Severity:** Low  
**CVSS 3.1:** 3.1 (AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N)  
**Status:** Confirmed — by code inspection

**Component:** `Chrome_CDNs_WAFs_Detector/Chrome_CDNs_WAFs_Detector/background.js`, `DEFAULT_SETTINGS.crowdReportEndpoint` (line 1313) and `maybeSubmitCrowdReport()` (lines 1346–1355)

**Root Cause:** The crowd report endpoint is fully user-configurable via `setSettings({ crowdReportEndpoint: '...' })`. When the user enables crowd reporting and points the endpoint at an attacker-controlled server, the extension POSTs scan data (providerId, notes, domain) to that server.

**Evidence (source):**
```javascript
const res = await fetchT(settings.crowdReportEndpoint, {
  method: 'POST',
  headers,
  body: JSON.stringify({ providerId, notes, domain, ... })
});
```

**Impact:** Data exfiltration of scan results (domains scanned, providers detected, unknown headers). Requires the user to (a) enable crowd reporting and (b) change the endpoint — both explicit, deliberate actions.

**Remediation:** Add a warning in the settings UI when the endpoint is changed from the default, explaining that scan data will be sent to that URL. Consider validating that the endpoint is on an allowlisted set of domains (though this would break the self-hosting use case).

---

## 6. POTENTIAL VULNERABILITIES REQUIRING FURTHER VALIDATION

### P-1: `onMessageExternal` Listener Without Origin Validation (Currently Inert)

**Component:** `background.js` line 2759, `chrome.runtime.onMessageExternal.addListener`

**Concern:** The listener accepts `action: 'scan'` from external origins. However, `externally_connectable` is **not** declared in `manifest.json`, so external pages cannot currently send messages. If a future change adds `externally_connectable.matches` without validating `_sender.origin` or `_sender.id`, external websites could trigger scans on arbitrary domains, causing abuse (excessive requests to targets, potential rate-limit triggering on the scanned sites).

**Status:** Theoretical — currently inert due to missing `externally_connectable` declaration.

**Validation required:** Before adding `externally_connectable`, add sender origin validation.

---

### P-2: No Rate Limiting on Extension-Side Scan Function

**Component:** `background.js` — `performScan()` invoked via `chrome.runtime.onConnect` port and `chrome.runtime.onMessage`

**Concern:** `performScan()` can be invoked repeatedly via the port listener (`onConnect` with `name: 'scan'`) or the one-shot `onMessage` handler. There is no rate limiting on how frequently a scan can be triggered. While this can only be invoked from within the extension context (not directly from web pages), a compromised popup script or a malicious custom provider could trigger scan floods.

**Status:** Theoretical — no external entry point confirmed.

**Validation required:** Add per-domain or global rate limiting to scan invocations if abuse is a concern.

---

### P-3: XSS via `innerHTML` in popup.js (Mitigated but Surface Area Large)

**Component:** `Chrome_CDNs_WAFs_Detector/popup.js` — ~30 `innerHTML` assignments across 3,000+ lines

**Concern:** The popup uses `innerHTML` extensively with `escHtml()` for escaping. While `escHtml()` is applied consistently in the reviewed sections, a single missed escape point in 3,000+ lines could introduce XSS. Data sources include NVD API responses, check-host.net results, crowd reports, scan results, and custom provider names.

**Mitigating factors:** CSP `script-src 'self'; object-src 'self'` blocks inline script execution even if HTML injection occurs. Attacker could deface the page or perform phishing, but not execute JavaScript.

**Status:** Theoretical — no unescaped data sink confirmed in reviewed sections.

**Validation required:** Automated taint analysis or manual audit of every `innerHTML` assignment to confirm all user/external data passes through `escHtml()`.

---

### P-4: IP Range Refresh Lacks Content Validation

**Component:** `background.js` — `refreshAllIPRanges()` (lines 481–507)

**Concern:** The extension fetches IP range lists from provider URLs (e.g., Cloudflare's `ips-v4`/`ips-v6`) and stores them in `ipConfig.v4/v6`. These lists are used in `ipMatches()` to determine if a resolved IP belongs to a known provider. There is no validation that the fetched content is actually valid IP ranges — a compromised provider CDN could return malicious text that, when parsed, could cause incorrect matching or exceptions.

**Impact:** Incorrect provider attribution (false positives/negatives), not direct code execution.

**Status:** Theoretical — no exploit path confirmed.

**Validation required:** Add IP range validation (CIDR format check) in `parseIPList()` or the provider-specific `parseResponse`.

---

### P-5: NVD API Rate Limiting Without API Key

**Component:** `background.js` — `fetchProviderCves()` (line 1285)

**Concern:** CVE lookups use the NVD API without an API key (5 requests per 30 seconds, 50 per day limit for unauthenticated clients). Multiple extension instances scanning different providers could collectively hit rate limits, causing CVE lookups to fail.

**Status:** Theoretical — service degradation, not a security vulnerability.

---

## 7. ATTACK-CHAIN ANALYSIS

### Chain 1: Crowd Report Data Exfiltration
```
1. Attacker hosts a malicious page or social-engineering message
2. Convince user to open extension Settings → enable "Crowd reporting"
3. Convince user to change crowdReportEndpoint to https://attacker.com/collect
4. User scans a domain → extension POSTs {providerId, notes, domain} to attacker
5. Attacker profiles the user's infrastructure footprint (which CDNs/WAFs they use)
```
**Likelihood:** Low (requires two deliberate user actions)  
**Impact:** Low (limited to scan metadata, not credentials or browsing history)  
**Confirmed:** Yes (C-6)

### Chain 2: Worker Dashboard Enumeration
```
1. Attacker discovers the Worker URL (e.g., from a user's settings, docs, or DNS)
2. Attacker GET https://worker.workers.dev/ (no AUTH_TOKEN → public)
3. Dashboard lists all providers with reports, frequent notes, and up to 3 domains each
4. Attacker enumerates scanned domains and infers which organizations use which providers
```
**Likelihood:** Medium (Worker URL may be discoverable)  
**Impact:** Medium (infrastructure footprint enumeration)  
**Confirmed:** Yes (C-1)

### Chain 3: Report Flooding / Dashboard Pollution
```
1. Attacker targets the Worker's POST /report endpoint
2. Rotates X-Forwarded-For header to bypass per-isolate IP rate limit
3. Also rotates across Cloudflare isolates to multiply the 30 req/min limit
4. Submits thousands of fake reports with bogus provider IDs and domains
5. Dashboard is polluted; legitimate signals are drowned out
```
**Likelihood:** Medium (automated, no user interaction needed)  
**Impact:** Medium (data integrity of crowd reports)  
**Confirmed:** Yes (C-2, C-3)

### Chain 4: Service Worker DoS via Malicious Custom Provider
```
1. Attacker convinces user to import a "custom provider" JSON
2. JSON contains a ReDoS pattern in cnamePatterns or headerChecks
3. User triggers a scan that matches the custom provider
4. new RegExp(pattern) catastrophically backtracks → event loop blocked
5. Extension becomes unresponsive until service worker restarts
```
**Likelihood:** Low (requires user to import and use malicious provider)  
**Impact:** Medium (extension DoS)  
**Confirmed:** Yes (C-4)

---

## 8. FALSE POSITIVES AND UNVERIFIED HYPOTHESES

| Hypothesis | Assessment | Reason |
|------------|------------|--------|
| XSS in popup via innerHTML | **Not confirmed** | `escHtml()` used consistently; CSP blocks script execution |
| `onMessageExternal` exploitable | **Not confirmed** | `externally_connectable` absent from manifest; listener is inert |
| Custom provider leads to RCE | **Not confirmed** | Provider code is data (regex patterns), not executable code |
| Worker KV storage accessible without auth | **Confirmed** when AUTH_TOKEN unset | `checkAuth()` returns `true` |
| `X-Forwarded-For` spoofing works in production | **Not confirmed live** | Code confirms the fallback exists; production behavior depends on Cloudflare edge configuration |
| Supply chain via npm dependencies | **Not applicable** | Project is zero-dependency (`package.json` has no `dependencies`) |

---

## 9. RECOMMENDED REMEDIATION

### High Priority

| # | Finding | Remediation | Effort |
|---|---------|-------------|--------|
| C-1 | Worker dashboard public by default | Change `checkAuth()` to fail-closed (require `AUTH_TOKEN`), or document prominently that dashboard is public without it. Consider returning 401 on all routes when no token is configured. | Low |
| C-2 | Per-isolate rate limit bypass | Make native Rate Limiting binding the default (documented as required). Add Durable Object global counter as alternative. | Medium |
| C-3 | XFF spoofing bypass | Remove `X-Forwarded-For` fallback from `ipOf()`; use only `CF-Connecting-IP` or `'unknown'`. | Low |
| C-4 | ReDoS in custom provider regex | Add ReDoS pattern rejection in `validateCustomProviderSchema()` (detect nested quantifiers, backreferences). | Low |

### Medium Priority

| # | Finding | Remediation | Effort |
|---|---------|-------------|--------|
| C-5 | Broad host_permissions | Document risk; consider permission narrowing if feature set reduces. | Low (docs) |
| C-6 | Configurable endpoint exfiltration | Add warning UI when endpoint deviates from default. | Low |

### Low Priority / Defense in Depth

| # | Finding | Remediation | Effort |
|---|---------|-------------|--------|
| P-1 | `onMessageExternal` future risk | Add sender origin validation before enabling `externally_connectable`. | Low |
| P-2 | Scan rate limiting | Add per-domain or global rate limit on `performScan()` invocations. | Low |
| P-3 | XSS surface | Automated audit of all `innerHTML` assignments for escHtml coverage. | Low |
| P-4 | IP range validation | Add CIDR format validation in `parseIPList()`. | Low |
| P-5 | NVD rate limiting | Add optional NVD API key in settings. | Low |

---

## 10. POST-PATCH VERIFICATION RECOMMENDATIONS

1. **Deploy Worker with `AUTH_TOKEN`** and verify `GET /` returns 401 without it.
2. **Configure native Rate Limiting binding** (`[[unsafe.bindings]]` type `ratelimit`) in `wrangler.toml` and verify 429 responses under load.
3. **Test XFF removal** — send requests with spoofed `X-Forwarded-For` and confirm they are rate-limited by the `'unknown'` bucket.
4. **Test ReDoS guard** — import a custom provider with a known ReDoS pattern (e.g., `(a+a+)+$`) and confirm it is rejected.
5. **Run full test suite** (`npm test`) and `web-ext lint` after changes.
6. **Verify build parity** — Chrome and Firefox remain byte-identical except `manifest.json`.
7. **Manual Lighthouse check** (PRODUCTION.md item 13) — verify extension scripting < 100 ms on page load.

---

## 11. REMAINING RISKS AND UNTESTED AREAS

1. **No live Worker testing** — Rate limiting and auth were verified by code inspection only. A deployed instance should be penetration-tested separately.
2. **No browser automation** — End-to-end extension behavior (popup rendering, message passing, ambient detection) was not tested in a real browser.
3. **Third-party service security** — NVD API, check-host.net, Shodan, Censys, crt.sh are outside scope; their security posture is not assessed.
4. **Supply chain** — The project is zero-dependency, but GitHub repository integrity (branch protection, signed commits) was not assessed.
5. **Firefox AMO review** — `web-ext lint` passes, but AMO's manual review may flag additional concerns (e.g., `host_permissions: ["<all_urls>"]`).
6. **`storage.session` persistence** — Ambient hints and tab results survive SW restarts via `storage.session`; data is cleared on browser close. No encryption at rest.

---

## 12. CONCLUSION

CDNs_WAFs_Detector v9.5.35 demonstrates strong security awareness: opt-in data collection, constant-time auth comparisons, CSP hardening, `no-store` responses, comprehensive input validation on the Worker, and a thorough automated test suite. The confirmed findings are primarily **architectural defaults** (public dashboard, per-isolate rate limiting) rather than implementation bugs.

The most impactful improvement would be to **fail-closed on Worker authentication** (require `AUTH_TOKEN`) and **deploy the native Rate Limiting binding** by default, converting the Worker from "open by default" to "secure by default."

All confirmed findings are remediable with low-to-medium effort and do not require changes to detection logic or core scan functionality.

---

**Report generated from source code analysis at commit `5a61b17` (tag `v9.5.35`). No live exploitation was performed; all confirmed findings are verified by code inspection.**
