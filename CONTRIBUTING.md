# Contributing

Thanks for helping improve CDNs/WAFs Detector. This project holds a high
correctness bar — please read the rules below before opening a PR.

## The one rule that matters most: no bịa (no fabrication)

Every detector signal must be backed by a **real, publicly documented,
client-observable** artifact (a response header, cookie, CNAME target, or
`Server` banner). If a provider has no such public signal, it is either omitted
or shipped **CNAME-only and hard-capped**, and labeled "unverified" — never
invented to fill a slot. Do not add a signal you cannot point to a source for.

## Setup

This repo has **zero runtime dependencies**. You only need Node 20+ (see
`.nvmrc`) for the test/CI tooling.

```bash
npm install        # no-op aside from tooling; there are no deps
npm test           # full suite
npm run check      # node --check every shipped .js
npm run version:check
```

## Versioning

`package.json` is the **single source of truth** for the version. Never hardcode
a version in a manifest or CHANGELOG by hand — bump `package.json` and run:

```bash
npm run version:sync     # writes both manifests, verifies both CHANGELOGs
```

Use **sequential** `9.5.x` bumps (e.g. `9.5.21` → `9.5.22`), not minor jumps.
Every release needs a matching `## v<version>` H2 heading in **both**
`Chrome_CDNs_WAFs_Detector/CHANGELOG.md` and the Firefox copy.

## Build parity

The two builds must stay **byte-identical except `manifest.json`**. If you edit
a shared file (anything other than `manifest.json`), apply the same change to
both `Chrome_CDNs_WAFs_Detector/` and `FireFox_CDNs_WAFs_Detector/`. The
`test/test-manifest.js` suite enforces this and will fail the build otherwise.

## Adding or changing a provider

A provider must be registered in **all** of these places, or it will be half-wired:

1. its own `<id>.js` file (exports onto `self.CDN_PROVIDERS`),
2. `background.js` `importScripts(...)`,
3. `provider-meta.js` (id → `{ name, color }`),
4. `popup.js` `PROVIDER_UI` (signal rows must reference real `freshSignals()` keys),
5. the taxonomy tree `TAXONOMY[].ids` grouping.

`npm test` checks the registry contract, the `provider-meta` ↔ registry id match,
and the `PROVIDER_UI` ↔ `freshSignals()` cross-check.

## Commit / release

- Keep one logical change per commit; write a clear message.
- Releases are cut by tagging `v<version>`; `.github/workflows/release.yml`
  builds the Chrome + Firefox zips and publishes a GitHub Release.
- Do not commit build artifacts (`*.zip`), `node_modules/`, or `.wrangler/`.

## Code style

- 2-space indent, UTF-8, LF (see `.editorconfig`).
- No placeholders, TODOs, or dead stubs in shipped code.
- Prefer small, pure, testable functions; add tests alongside behavior changes.