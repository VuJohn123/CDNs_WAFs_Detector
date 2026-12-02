// CDN/WAF Detector — Crowd-sourced signature collector + Dashboard
// Deploy: wrangler deploy   (see README.md)
// KV binding: REPORTS

const MAX_PER_PROVIDER = 500;
const MAX_NOTE_LENGTH  = 300;
// Hard cap on the accepted POST body. A report is tiny (a provider id, a few
// short notes, a domain); anything larger is abuse, so reject before parsing.
const MAX_BODY_BYTES   = 4096;
// Upper bound on how many provider sections the dashboard will render. The
// registry has ~98 providers, so this is purely a defensive cap against a
// pathologically large KV namespace.
const MAX_DASHBOARD_PROVIDERS = 200;
// In-isolate cache for the rendered dashboard. The dashboard is an amplifier
// (1 request -> 1 KV list + N KV reads), so a short-lived cache collapses a
// burst of GET / requests into a single KV scan per isolate per window. Keyed
// by `env` (a WeakMap) so multiple bindings/namespaces never share a render.
const DASHBOARD_CACHE_MS = 5000;
const _dashboardCache   = new WeakMap(); // env -> { ts, html }
// Best-effort per-IP rate limit, applied to EVERY route (not just POST) so a
// flood of cheap GET / dashboard hits is throttled too. State is per-isolate
// (each Cloudflare isolate keeps its own Map), so this is a speed bump against
// casual flooding, not a global quota — a determined attacker rotating isolates
// can still get through. For a hard guarantee, set AUTH_TOKEN and front the
// Worker with Cloudflare's native Rate Limiting / WAF or a Durable Object.
const RATE_LIMIT       = 30;       // requests allowed per window per IP
const RATE_WINDOW_MS   = 60000;    // 1 minute
const RATE_BUCKETS_MAX = 10000;    // hard cap on tracked IPs (memory bound)
const rateBuckets      = new Map(); // ip -> { count, resetAt }

function rateLimited(ip) {
  const now = Date.now();
  let b = rateBuckets.get(ip);
  if (!b || now >= b.resetAt) { b = { count: 0, resetAt: now + RATE_WINDOW_MS }; rateBuckets.set(ip, b); }
  b.count++;
  // Bound memory under a unique-IP flood: first drop expired windows, and if
  // the map is still over the cap (a flood of fresh, unexpired IPs) reset it
  // wholesale. This caps the limiter's own footprint at ~RATE_BUCKETS_MAX.
  if (rateBuckets.size > RATE_BUCKETS_MAX) {
    for (const [k, v] of rateBuckets) if (now >= v.resetAt) rateBuckets.delete(k);
    if (rateBuckets.size > RATE_BUCKETS_MAX) rateBuckets.clear();
  }
  return b.count > RATE_LIMIT;
}

// Client IP for rate limiting. CF-Connecting-IP is set by Cloudflare's edge and
// is the trustworthy value; X-Forwarded-For is a best-effort fallback.
function ipOf(request) {
  return request.headers.get('CF-Connecting-IP') ||
         request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() || 'unknown';
}

// Third-layer, account-wide rate limit via Cloudflare's native Rate Limiting
// binding (Wrangler >= 4.36). Feature-detected: when the binding is not
// configured (the default, and in `wrangler dev` / tests without it) this is a
// no-op and the in-isolate limiter still applies, so existing deployments keep
// working unchanged. The binding is approximate and per-location, but caps load
// across ALL isolates — the hard global ceiling the in-isolate Map can't give.
// For a strict global limit, also front the Worker with a WAF rate-limiting rule
// (see README). Never fail-closed on a limiter error; the in-isolate layer still
// runs, so an error here can only make us more permissive, never less.
async function nativeRateLimited(env, ip) {
  const rl = env && env.RATE_LIMITER;
  if (!rl || typeof rl.limit !== 'function') return false;
  try {
    const res = await rl.limit({ key: ip });
    return res && res.success === false;
  } catch {
    return false;
  }
}

// Constant-time string comparison for the auth token, so a wrong token can't
// be recovered byte-by-byte via response-timing differences. Length differences
// are folded into the accumulator and the loop always runs the full max length.
function timingSafeEqual(a, b) {
  const sa = String(a), sb = String(b);
  const len = Math.max(sa.length, sb.length);
  let diff = sa.length ^ sb.length;
  for (let i = 0; i < len; i++) {
    diff |= (sa.charCodeAt(i) || 0) ^ (sb.charCodeAt(i) || 0);
  }
  return diff === 0;
}

function withCors(resp) {
  const h = new Headers(resp.headers);
  h.set('Access-Control-Allow-Origin', '*');
  h.set('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
  h.set('Access-Control-Allow-Headers', 'Content-Type');
  // Reports and the dashboard are sensitive; never let a shared cache keep them.
  h.set('Cache-Control', 'no-store');
  // Never leak the ?token= query param (or any URL) to third parties via Referer.
  h.set('Referrer-Policy', 'no-referrer');
  // Don't let a browser MIME-sniff a JSON/text body into something executable.
  h.set('X-Content-Type-Options', 'nosniff');
  return new Response(resp.body, { status: resp.status, headers: h });
}
const json = (data, status = 200) =>
  withCors(new Response(JSON.stringify(data), {
    status, headers: { 'Content-Type': 'application/json' }
  }));
const html = (body, status = 200) =>
  withCors(new Response(body, {
    status,
    headers: {
      'Content-Type': 'text/html;charset=UTF-8',
      // The dashboard is a single self-contained document with inline <style>
      // and no scripts; lock it down so even a future edit can't introduce a
      // script-injection vector. (All dynamic values are already escHtml'd.)
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    }
  }));

function escHtml(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

// Optional auth. If the Worker is deployed with an AUTH_TOKEN secret, every
// route (dashboard, /reports, /report) requires it — supplied either as
// `Authorization: Bearer <token>` (what the extension sends) or `?token=`
// (handy for opening the dashboard in a browser). When AUTH_TOKEN is unset the
// Worker behaves exactly as before, so existing deployments keep working; set
// the secret to stop the dashboard from publicly listing reported domains.
function checkAuth(request, env) {
  if (!env || !env.AUTH_TOKEN) return true;
  const url = new URL(request.url);
  const bearer = (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
  const queryTok = url.searchParams.get('token') || '';
  // Constant-time compare; never short-circuit on the first mismatching byte.
  const okBearer = timingSafeEqual(bearer, env.AUTH_TOKEN);
  const okQuery  = timingSafeEqual(queryTok, env.AUTH_TOKEN);
  return okBearer || okQuery;
}

function buildDashboard(data) {
  const providers = Object.keys(data).sort();
  const totalReports = Object.values(data).reduce((s, v) => s + v.length, 0);

  const rows = providers.map(pid => {
    const reports = data[pid];
    if (!reports.length) return '';
    const freq = {};      // note -> report count
    const domains = {};   // note -> Set of distinct domains seen with it
    for (const r of reports) {
      for (const note of (r.notes || [])) {
        const k = note.toLowerCase().trim();
        freq[k] = (freq[k] || 0) + 1;
        if (r.domain) (domains[k] ||= new Set()).add(r.domain);
      }
    }
    const sorted = Object.entries(freq).sort((a,b) => b[1]-a[1]).slice(0, 20);
    const noteRows = sorted.map(([note, count]) => {
      const domainSet = domains[note];
      const domainCell = domainSet
        ? `${domainSet.size} domain${domainSet.size > 1 ? 's' : ''}${domainSet.size <= 3 ? ': ' + escHtml([...domainSet].join(', ')) : ''}`
        : '<span class="empty">—</span>';
      return `<tr><td>${escHtml(note)}</td><td class="num">${count}</td><td>${domainCell}</td></tr>`;
    }).join('');
    return `
      <section>
        <h2>${escHtml(pid)} <span class="badge">${reports.length} reports</span></h2>
        <table><thead><tr><th>Note</th><th>Count</th><th>Distinct domains</th></tr></thead>
        <tbody>${noteRows || '<tr><td colspan="3" class="empty">No text notes yet</td></tr>'}</tbody></table>
      </section>`;
  }).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CDN/WAF Detector — Crowd Report Dashboard</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0d111a;color:#dde4f0;padding:32px;font-size:13px;line-height:1.55}
  h1{font-size:22px;font-weight:700;color:#e2e8f0;margin-bottom:6px}
  .meta{color:#6b7a95;font-size:11.5px;margin-bottom:28px}
  section{background:#131922;border:1px solid #1e2a3a;border-radius:10px;padding:18px 20px;margin-bottom:16px}
  h2{font-size:14px;font-weight:700;color:#c8d6f0;margin-bottom:12px;display:flex;align-items:center;gap:10px}
  .badge{font-size:10px;background:#1e2a3a;color:#8694a8;padding:2px 9px;border-radius:20px;font-weight:400}
  table{width:100%;border-collapse:collapse}
  th{text-align:left;padding:7px 10px;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.5px;color:#4a5a70;border-bottom:1px solid #1e2a3a}
  td{padding:7px 10px;border-bottom:1px solid #131922;font-size:11.5px;color:#8694a8;word-break:break-all}
  td:first-child{color:#c8d6f0}
  .num{text-align:right;font-family:monospace;color:#1ed4ff!important;font-weight:600}
  .empty{color:#4a5a70;font-style:italic;text-align:center;padding:12px}
  .stats{display:flex;gap:20px;margin-bottom:24px}
  .stat{background:#131922;border:1px solid #1e2a3a;border-radius:8px;padding:12px 18px}
  .stat-n{font-size:26px;font-weight:700;color:#1ed4ff;font-family:monospace}
  .stat-l{font-size:10px;color:#4a5a70;margin-top:2px;text-transform:uppercase;letter-spacing:.5px}
  .empty-state{color:#4a5a70;font-style:italic;padding:20px 0;text-align:center}
</style>
</head>
<body>
<h1>CDN/WAF Detector — Crowd Reports</h1>
<div class="meta">Signal submissions from opted-in extension installs — each includes a provider ID, a header/note, and (as of v9.5.9) the domain it was seen on, so you can tell whether a header is corroborated across many unrelated sites (real provider signal) or only ever seen on one (probably that site's own header, not this provider's).<br>
Endpoint: <code>POST /report</code> · Review: <code>GET /reports?provider=ID</code> · This stores domains, which is sensitive — set an <code>AUTH_TOKEN</code> Worker secret to require <code>Authorization: Bearer &lt;token&gt;</code> (or <code>?token=</code>) on every route. With no token set the dashboard is public, as before.</div>
<div class="stats">
  <div class="stat"><div class="stat-n">${providers.length}</div><div class="stat-l">Providers with reports</div></div>
  <div class="stat"><div class="stat-n">${totalReports}</div><div class="stat-l">Total submissions</div></div>
</div>
${rows || '<div class="empty-state">No reports yet. Enable crowd reporting in the extension Settings and set this worker\'s URL as the endpoint.</div>'}
</body></html>`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') return withCors(new Response(null, { status: 204 }));

    // Rate limit EVERY route (dashboard, /reports, /report) per IP — the open
    // dashboard is an amplifier, so throttling only POST is not enough. Two
    // layers: (1) the native Rate Limiting binding, if configured, caps load
    // across all isolates (approximate, per-location); (2) the in-isolate
    // rateLimited() Map is the always-on speed bump that also works in
    // `wrangler dev`/tests. Set AUTH_TOKEN + a WAF edge rule for a hard global
    // guarantee (see nativeRateLimited()/rateLimited() notes).
    const ip = ipOf(request);
    if (await nativeRateLimited(env, ip) || rateLimited(ip))
      return json({ error: 'Rate limit exceeded' }, 429);

    // Auth gate (after OPTIONS + rate limit). No-op unless the Worker defines an
    // AUTH_TOKEN secret.
    if (!checkAuth(request, env)) return json({ error: 'Unauthorized' }, 401);

    if (request.method === 'GET' && (url.pathname === '/' || url.pathname === '/dashboard')) {
      // Serve a recent render from the per-isolate cache to collapse bursts.
      const cached = _dashboardCache.get(env);
      if (cached && Date.now() - cached.ts < DASHBOARD_CACHE_MS) return html(cached.html);
      try {
        const keys  = await env.REPORTS.list();
        const data  = {};
        // Cap the fan-out so a huge namespace can't turn one request into an
        // unbounded number of KV reads.
        const limited = keys.keys.slice(0, MAX_DASHBOARD_PROVIDERS);
        await Promise.all(limited.map(async k => {
          const pid = k.name.replace(/^provider:/, '');
          const raw = await env.REPORTS.get(k.name);
          // Skip any single corrupt/non-array record rather than failing the
          // entire dashboard — one bad provider must not hide all the others.
          try {
            const parsed = raw ? JSON.parse(raw) : [];
            data[pid] = Array.isArray(parsed) ? parsed : [];
          } catch { /* leave this provider out of the dashboard */ }
        }));
        const rendered = buildDashboard(data);
        _dashboardCache.set(env, { ts: Date.now(), html: rendered });
        return html(rendered);
      } catch (e) {
        // Log the real cause server-side (visible in `wrangler tail`); return a
        // generic message so internal details never reach the client.
        console.error('dashboard error:', e && e.message);
        return html('<pre>Dashboard unavailable. Check the Worker logs.</pre>', 500);
      }
    }

    if (request.method === 'POST' && url.pathname === '/report') {
      // Reject oversized bodies up front (Content-Length is a fast pre-check;
      // the post-read length check below catches a missing/lying header).
      const declared = Number(request.headers.get('Content-Length') || 0);
      if (declared > MAX_BODY_BYTES) return json({ error: 'Payload too large' }, 413);

      let body;
      try {
        const text = await request.text();
        if (text.length > MAX_BODY_BYTES) return json({ error: 'Payload too large' }, 413);
        body = JSON.parse(text);
      } catch { return json({ error: 'Invalid JSON' }, 400); }
      // A report must be a plain JSON object. Reject null, arrays, and scalars
      // (e.g. `null`, `[1,2]`, `5`, `"x"`) here so the field access below can
      // never throw on an unexpected shape.
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        return json({ error: 'Invalid report' }, 400);
      }
      const providerId = String(body.providerId || '').slice(0, 40).replace(/[^a-z0-9_-]/gi, '');
      if (!providerId) return json({ error: 'Missing providerId' }, 400);
      const notes = [
        ...(Array.isArray(body.unknownHeaderNames) ? body.unknownHeaderNames : []),
        ...(body.notes ? [body.notes] : [])
      ].map(s => String(s).slice(0, MAX_NOTE_LENGTH)).filter(Boolean).slice(0, 5);
      if (!notes.length) return json({ error: 'Empty report' }, 400);
      // Domain is sent deliberately as of the extension's v9.5.9 — lets a
      // human reviewer see whether a header shows up across many unrelated
      // domains (real evidence it's this provider's own signal) versus
      // only ever on one domain (much more likely to be that domain's own
      // application header, not a provider signal at all).
      const domain = String(body.domain || '').slice(0, 253).toLowerCase().replace(/[^a-z0-9.-]/g, '');
      const key      = `provider:${providerId}`;
      // The stored value is untrusted: it may be corrupt or a non-array (a
      // previous bug, manual edit, or partial write). Never let that throw —
      // fall back to an empty list so a single bad record can't permanently
      // break all future reports for this provider.
      let existing;
      try {
        const parsed = JSON.parse(await env.REPORTS.get(key) || '[]');
        existing = Array.isArray(parsed) ? parsed : [];
      } catch { existing = []; }
      existing.unshift({ notes, domain: domain || null, engineVersion: body.engineVersion || null, ts: Date.now() });
      await env.REPORTS.put(key, JSON.stringify(existing.slice(0, MAX_PER_PROVIDER)));
      return json({ ok: true });
    }

    if (request.method === 'GET' && url.pathname === '/reports') {
      const pid = (url.searchParams.get('provider') || '').replace(/[^a-z0-9_-]/gi, '');
      if (!pid) return json({ error: '?provider= required' }, 400);
      try {
        const raw = await env.REPORTS.get(`provider:${pid}`);
        if (!raw) return json([]);
        const parsed = JSON.parse(raw);
        return json(Array.isArray(parsed) ? parsed : []);
      } catch {
        return json({ error: 'Stored reports are unreadable' }, 500);
      }
    }

    return json({ error: 'Not found' }, 404);
  }
};
