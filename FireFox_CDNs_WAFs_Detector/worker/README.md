# Crowd-sourced signature backend (optional, D2)

This is **not loaded by the extension**. It's a separate Cloudflare Worker
you can deploy yourself if you want to turn on "Crowd-sourced signatures"
in the extension's Settings page. The extension works completely fine
without ever deploying this — the feature defaults to **off**, and nothing
is sent off-device unless the user explicitly enables it.

## What it does

Collects small notes like *"saw header X-Foo-Edge on Cloudflare that isn't
tracked yet"*, grouped by provider — plus, since v9.5.9, the **domain** the
header was seen on (so a reviewer can tell a real provider-wide signal from
a header that only ever shows up on one site). No IP address is ever sent.
Because the domain is included, treat the report store as sensitive — see
`AUTH_TOKEN` below. (See `maybeSubmitCrowdReport()` in `background.js`.)

## Deploy it yourself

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

# Optional (Wrangler >= 4.36): native account-wide rate limiting across all
# isolates. Feature-detected — omit it and the in-Worker limiter still applies.
# [[unsafe.bindings]]
# name = "RATE_LIMITER"
# type = "ratelimit"
# namespace_id = "1001"

[observability]
enabled = true
head_sampling_rate = 0.1
```

After `wrangler deploy`, you'll get a URL like
`https://cdnwaf-crowd-signatures.<your-subdomain>.workers.dev`.

## Protect it with `AUTH_TOKEN` (recommended)

The report store holds domains, and the dashboard lists them. To require a
secret on **every** route, set an `AUTH_TOKEN` Worker secret:

```bash
wrangler secret put AUTH_TOKEN
# paste a long random string when prompted
```

Then put the same token in the extension's Settings (token field). When
`AUTH_TOKEN` is set, requests must carry `Authorization: Bearer <token>`
(the extension) or `?token=<token>` (a browser). When it is unset the
Worker is open, as before — so set it before storing real domains. Token
comparison is constant-time and all responses are `Cache-Control: no-store`.

## Wire it up in the extension

1. Open the extension popup → **⚙ Settings**.
2. Toggle **Enable reporting** on (it is off by default).
3. Paste `https://your-worker-url/report` into the endpoint field (and the
   token, if you set `AUTH_TOKEN`).

## Reviewing submitted reports

`GET https://your-worker-url/` (or `/dashboard`) renders a built-in HTML
dashboard. `GET https://your-worker-url/reports?provider=cloudflare`
returns the raw JSON list for that provider. Both require the `AUTH_TOKEN`
(via `?token=` in a browser, or `Authorization: Bearer`) once you've set it.

## Limits and abuse controls baked into the Worker

- Max 5 note strings per report, 300 chars each (truncated, not rejected).
- Max 500 stored reports per provider (oldest dropped first).
- Request body capped at 4 KB — larger `POST /report` bodies get `413`.
- Best-effort per-IP rate limit on **every** route (30/min), including the
  dashboard GET (cached per-isolate for a few seconds to collapse bursts). A
  speed bump, not a global quota. Two optional, feature-detected stronger
  layers (the Worker works unchanged without either): the native **Rate
  Limiting binding** (`RATE_LIMITER`, see `wrangler.toml`) caps load across all
  isolates, and a **Cloudflare WAF rate-limiting rule** in front of the Worker
  gives a hard global ceiling. Set `AUTH_TOKEN` too.
- All responses are `Cache-Control: no-store`.

## Hard global rate limiting (optional, Cloudflare Rate Limiting rule)

The in-Worker limiter is **per-isolate** and best-effort: Cloudflare runs the
Worker in many isolates, so a client can exceed "30/min" by hitting different
ones. For a *global* quota that holds across all isolates, add a native
**Cloudflare Rate Limiting rule** in front of the Worker (dashboard config, no
code change):

1. Cloudflare dashboard → **Security → WAF → Rate limiting rules**.
2. **If** `Hostname` = your Worker host **and** `URI Path` = `/report` **and**
   **Method** = `POST`, **then** *Block* when the rate exceeds e.g. **60 req /
   60 s**, keyed on **IP**.
3. Save. The rule runs at the edge **before** the Worker, capping total traffic
   globally.

The edge rule (hard global ceiling) and the in-Worker limiter (per-isolate, also
active in `wrangler dev`/tests) are complementary layers — no Durable Object
needed for the global-quota case.