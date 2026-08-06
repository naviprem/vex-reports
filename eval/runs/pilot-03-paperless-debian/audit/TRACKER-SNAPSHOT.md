# Tracker snapshot — pilot-03 (paperless-ngx 2.20.15, Debian 13 trixie)

| field | value |
|---|---|
| fetched | 2026-07-05 |
| tracker | security-tracker.debian.org (Debian 13 "trixie") |
| form | per-CVE excerpts, not the full tracker dump |
| captured_from | the v1 Runner run's own F2 output (`audit/f2-results.json`, 142 entries) |

## What this is, and what it is not

This is the F2 data the v1 run actually read on 2026-07-05, recovered from that run's
audit output. It covers the 142 OS-package work items in that run.

It is **not** a full `tracker/data/json` dump, so a re-run that encounters a package
outside these 142 entries will have to go to the network for it — and that query is
live, and therefore drift-exposed. Record any such query and its date in the evidence
file.

For future pilots, capture the full dump at adjudication time instead:

    curl -s https://security-tracker.debian.org/tracker/data/json > debian-trixie.json

## Known drift since this snapshot

- **expat CVE-2025-59375** — was `no-dsa` here; Debian published `2.8.2-1~deb13u1`
  before the 2026-08-05 re-run. The corresponding suite entry is marked stale.
