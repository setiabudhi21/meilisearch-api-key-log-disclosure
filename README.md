# Meilisearch — Low-privileged `metrics.get` API key can read remote/export API keys from debug logs

**Severity:** Reported as High 7.7 — CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:C/C:H/I:H/A:N
(maintainer assessed it lower: a `metrics.get` key holder is considered part
of the team managing the server)
**CWE:** CWE-532 (Insertion of Sensitive Information into Log File),
secondary CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
**Affected:** Meilisearch <= v1.58.0 · **Fixed in:** v1.60.0
**Tested on:** Meilisearch v1.58.0, HEAD `78b61e06e7f861c762ccc231b6acf02cb96057f0`
(26 November 2026)
**Reported:** 26 November 2026 by email to security@meilisearch.com ·
**Fix:** [PR #6771 "Redact API Keys"](https://github.com/meilisearch/meilisearch/pull/6771),
merged 7 December 2026, released in
[v1.60.0](https://github.com/meilisearch/meilisearch/releases/tag/v1.60.0) the same day

## Summary

A holder of a low-privileged API key with only the `metrics.get` action could
open a live log stream (`POST /logs/stream`, documented scope: `metrics.get`)
with a debug-level filter and receive the full contents of other Meilisearch
instances' API keys. Three `debug!()` statements logged secret-bearing structs
verbatim:

- `GET /network` logged the whole `Network` — including every federated
  remote's `search_api_key` and `write_api_key` in plaintext.
- `PATCH /network` logged the incoming `Network` the same way.
- `POST /export` logged the whole `Export` — including the destination
  instance's `api_key` in plaintext.

The stolen remote **write** key gives full write access on the remote
federated instance — cross-instance privilege escalation from a monitoring
key. The same keys were carefully redacted everywhere else in the codebase
(`hide_secret()` in task views and settings); the debug logs were the one
place the redaction was forgotten.

Stated honestly: the logs route is off by default and must be enabled by the
operator (`--experimental-enable-logs-route`), and the attacker must hold a
real `metrics.get` key and wait for an admin to perform a network or export
operation. No live server was run for this finding; the chain was proven from
the pinned source plus a simulation of the log emission (20/20 checks).

## Disclosure timeline

- **26 November 2026** — Reported privately by email to
  security@meilisearch.com (report ID MS-2-01), with full root-cause
  analysis and proof of concept.
- **2 December 2026** — Clément Renault, CTO & co-founder of Meilisearch,
  replied: "Thank you for the report. Very useful." He assessed the severity
  lower than reported and linked the fix,
  [PR #6771](https://github.com/meilisearch/meilisearch/pull/6771).
- **7 December 2026** — [PR #6771](https://github.com/meilisearch/meilisearch/pull/6771)
  merged and released in
  [v1.60.0](https://github.com/meilisearch/meilisearch/releases/tag/v1.60.0).
  The release
  notes describe the fix as an "internally reported issue" and do not credit
  the reporter.

This write-up is published after the fix shipped, as a record of the finding
and its timeline. Thanks to the Meilisearch team for the quick fix.
