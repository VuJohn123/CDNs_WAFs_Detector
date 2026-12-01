# Security Policy

## Scope

This repository ships a browser extension (Chrome + Firefox, Manifest V3) and a
separate Cloudflare Worker backend (in `worker/`). The extension itself makes no
network requests beyond the sites you explicitly scan and, **only if you opt in**,
the crowd-report endpoint you configure.

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Instead, open a
private security advisory via GitHub ("Security" → "Report a vulnerability") on
the repository, or contact the maintainer directly. Include:

- affected version (see `package.json` / either `manifest.json`),
- a minimal reproduction or proof of concept,
- the impact you observed.

We aim to acknowledge reports within a few days and to ship a fix in a
sequential `9.5.x` patch release.

## Threat model notes

- **Crowd reporting is off by default** (`crowdReportEnabled: false` in
  `background.js`). No domain or header data leaves the browser unless the user
  enables reporting and configures an endpoint.
- **Report data is sensitive** (it includes the scanned domain). Deployments of
  `worker/crowd-signatures-worker.js` should set an `AUTH_TOKEN` Worker secret so
  the dashboard and `/reports` are not world-readable. When set, the token is
  compared in constant time and all responses are `Cache-Control: no-store`.
- The Worker enforces a 4 KB request-body cap and a best-effort per-IP rate limit
  on `POST /report`. For a hard quota, front it with Cloudflare Rate Limiting or a
  Durable Object.
- Extension pages are locked to `script-src 'self'; object-src 'self'` via MV3 CSP.
- The optional `externally_connectable` webhook is **disabled by default**
  (`matches: []`); it only accepts messages from origins you add yourself.

## Supported versions

The latest released `9.5.x` line is supported. Older versions generally do not
receive security fixes.