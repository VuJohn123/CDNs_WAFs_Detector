# Crowd-sourced signature backend (D2)

This is **not loaded by the extension's own code bundle** — it's a separate
Cloudflare Worker, deployed independently, that the extension talks to over
plain HTTPS.

Crowd reporting is **OFF by default** (`crowdReportEnabled: false`), so
nothing is sent anywhere unless you explicitly enable it in the extension's
Settings. The endpoint field is pre-filled with the maintainer's deployed
instance, but because reporting is off, no data leaves your browser until you
turn it on. If you enable reporting, either accept that pre-filled endpoint
or replace it with a Worker you control (see below).

You can turn reporting on/off, or repoint it at your own deployment, any time
in the extension's Settings page.

## What it does

Collects small notes like *"saw header X-Foo-Edge on Cloudflare that isn't
tracked yet"*, grouped by provider — plus, as of v9.5.9, the domain the
header was seen on. Domain is included deliberately: it lets a reviewer
tell a header that's corroborated across many unrelated domains (real
provider signal) from one that only ever shows up on a single domain
(almost certainly that domain's own application header, not this
provider's). No IP address is ever sent, and nothing beyond the domain
itself (see `maybeSubmitCrowdReport()` in `background.js`).

Because a report includes the domain, **treat the report store as
sensitive** — see the `AUTH_TOKEN` section below.

## Deploy your own copy

You need a free Cloudflare account and `wrangler` (Cloudflare's CLI).

```bash
npm install -g wrangler
wrangler login

# Create the KV namespace that stores reports
wrangler kv namespace create REPORTS
# ^ copy the returned "id" into wrangler.toml below

wrangler deploy
```

### `wrangler.toml` (create this next to `crowd-signatures-worker.js`)

```toml
name = "cdnwaf-crowd-signatures"
main = "crowd-signatures-worker.js"
compatibility_date = "2026-12-01"
compatibility_flags = ["nodejs_compat"]

kv_namespaces = [
  { binding = "REPORTS", id = "PASTE_YOUR_KV_NAMESPACE_ID_HERE" }
]

# Optional but recommended: native account-wide rate limiting (Wrangler >= 4.36).
# Caps load across ALL isolates (the in-Worker limiter is per-isolate only). Create
# the namespace once with `wrangler` and paste its id, or omit this block entirely —
# the Worker feature-detects it and falls back to the in-isolate limiter when absent.
# [[unsafe.bindings]]
# name = "RATE_LIMITER"
# type = "ratelimit"
# namespace_id = "1001"

# Workers Logs & Traces (2026 best practice): searchable structured logs.
[observability]
enabled = true
head_sampling_rate = 0.1
```

After `wrangler deploy`, you'll get a URL like
`https://cdnwaf-crowd-signatures.<your-subdomain>.workers.dev`.
**Important**: the endpoint field in Settings must include the `/report`
path — the extension POSTs directly to whatever string is configured
there, with no path appended, and the Worker only accepts `POST` on
`/report` (a request to `/` with no path is handled separately, as the
dashboard — see below).

## Protect the dashboard and reports with `AUTH_TOKEN` (recommended)

The report store holds domains, and the dashboard lists them. To require a
secret on **every** route, set an `AUTH_TOKEN` Worker secret:

```bash
wrangler secret put AUTH_TOKEN
# paste a long random string when prompted
```

When `AUTH_TOKEN` is set, every route (dashboard, `/reports`, `/report`)
requires the token, supplied either as:

- `Authorization: Bearer <token>` — what the extension sends (paste the same
  token into the extension's Settings), or
- `?token=<token>` — handy for opening the dashboard in a browser.

When `AUTH_TOKEN` is **unset**, the Worker behaves as it always has (open
access), so existing deployments keep working — but then the dashboard is
world-readable, so set the secret before storing real domains. The token
comparison is constant-time, and responses are sent with `Cache-Control:
no-store` so shared caches never retain reports or the dashboard.

## Wire it up in the extension

1. Open the extension popup → **⚙ Settings**.
2. Turn **Enable reporting** on (it is off by default).
3. Paste your `https://your-worker-url/report` into the endpoint field. If
   you set an `AUTH_TOKEN` on the Worker, paste the same token into the
   token field so the extension can authenticate.

## Reviewing submitted reports

`GET https://your-worker-url/` (or `/dashboard`) renders a built-in HTML
dashboard with per-provider report counts and the most common notes.
`GET https://your-worker-url/reports?provider=cloudflare` returns the raw
JSON list for a single provider. Both require the `AUTH_TOKEN` (via
`?token=` in a browser, or `Authorization: Bearer`) once you've set it.

## Limits and abuse controls baked into the Worker

- Max 5 note strings per report, 300 chars each (truncated, not rejected).
- Max 500 stored reports per provider (oldest dropped first).
- Request body capped at 4 KB — larger `POST /report` bodies are rejected
  with `413` before parsing.
- Best-effort per-IP rate limit on **every** route (30 per minute, keyed on
  `CF-Connecting-IP` / `X-Forwarded-For`). This is a per-isolate speed bump,
  not a global quota. Two optional stronger layers, both feature-detected (the
  Worker works unchanged without either): (1) the native **Rate Limiting
  binding** (`RATE_LIMITER`, see `wrangler.toml` above) caps load across all
  isolates; (2) a **Cloudflare WAF rate-limiting rule** in front of the Worker
  gives a hard global ceiling. For a strict cross-location limit, a Durable
  Object also works.
- All responses are `Cache-Control: no-store`.

## Hard global rate limiting with a Cloudflare Rate Limiting rule (optional)

The in-Worker limiter above is **per-isolate** and best-effort: Cloudflare
runs your Worker in many isolates across hundreds of locations, so a determined
client can exceed "30/min" by hitting different isolates. For a *global*,
account-wide quota that holds regardless of isolate count, add a **native
Cloudflare Rate Limiting rule** in front of the Worker. This is a dashboard
configuration, not code — the Worker stays unchanged.

1. In the Cloudflare dashboard, open your zone (the `workers.dev` subdomain is
   covered by a zone you own; if you deploy on `*.workers.dev` without a custom
   domain, add a route/zone first, or apply the rule at the account level under
   **Security → WAF → Rate limiting rules**).
2. Create a **Rate limiting rule**:
   - **If** `Hostname` equals your Worker host **and** `URI Path` equals
     `/report` **and** the request **Method** is `POST`.
   - **Then** *Block* (or *Managed Challenge*) when the rate exceeds your
     threshold, e.g. **60 requests / 60 seconds**, keyed on **IP**.
3. Save and deploy. The rule runs at Cloudflare's edge **before** the request
   reaches your Worker, so it caps total traffic across all isolates.

The native rule and the in-Worker limiter are complementary layers: the edge
rule provides the hard global ceiling; the in-Worker limiter still protects
deployments where no edge rule is configured (and keeps working in local
`wrangler dev` / tests). You do not need a Durable Object for this — the native
Rate Limiting rule covers the global-quota case with zero code.