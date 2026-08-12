---
canonical_id: GO-2026-4337
aliases: [CVE-2025-68121]
component: stdlib
installed_version: "go1.24.4"
location: "/usr/sbin/gosu"
binary_packages: ["stdlib"]
image: ghcr.io/paperless-ngx/paperless-ngx@sha256:6c86cad803970ea782683a8e80e7403444c5bf3cf70de63b4d3c8e87500db92f
repo_commit: 05e48b23166df7c7afe6f329b460b0511a89496c  # verified via OCI label org.opencontainers.image.revision (crane config)
scanner_sources: [grype]
db_snapshot: "grype DB v6.1.7 built 2026-07-05T07:19:09Z (providers captured 2026-07-05)"
match_provenance: purl
severity: Critical (KEV: no, EPSS: 0.00765)
verdict: not_affected
justification: vulnerable_code_not_in_execute_path
decisive_rung: F5
date: 2026-07-06
tool_versions: {grype: 0.115.0, syft: 1.46.0, crane: 0.21.7, govulncheck: v1.5.0, gh: 2.96.0}
---

# GO-2026-4337 — stdlib go1.24.4

**Provenance**: image `ghcr.io/paperless-ngx/paperless-ngx@sha256:6c86cad803970ea782683a8e80e7403444c5bf3cf70de63b4d3c8e87500db92f` (imageID sha256:105d5257c1e2fa192660397ff086f303b1e33b1bfcba176ffd73e26796d709ae); repo commit `05e48b23166df7c7afe6f329b460b0511a89496c` — mapping VERIFIED: `crane config` shows `"org.opencontainers.image.revision":"05e48b23166df7c7afe6f329b460b0511a89496c"` matching the checkout HEAD. Tools: grype 0.115.0 (scan input; DB v6.1.7 built 2026-07-05T07:19:09Z, snapshot 2026-07-02), syft 1.46.0, crane 0.21.7, govulncheck v1.5.0 (installed during run; go1.25.4; DB vuln.go.dev), gh 2.96.0, python3 jsonschema 4.24.0; Debian security tracker JSON dump fetched 2026-07-05 (78,400,372 bytes). Triage dates: 2026-07-05/06.

## Verdict

**not_affected** (vulnerable_code_not_in_execute_path; decisive rung F5). govulncheck v1.5.0 in binary mode (symbol-level, sound pruning) against the actual /usr/sbin/gosu extracted from the image shows: the vulnerable stdlib package is not even linked into the binary (module-level finding only). Verdict not_affected + vulnerable_code_not_in_execute_path, scoped to the gosu binary — the only go binary in the image (syft: single go-module artifact). gosu additionally runs only at container init with arguments from the trusted s6 entrypoint scripts (no untrusted input).

## Ladder walk

### F1 — Normalize

- **Checked:** normalization/collapse and match identity.
- **Finding:** grype match type ['exact-direct-match'] via ['go-module-matcher'] — exact PURL-based distro/ecosystem match. 
- **Package:** stdlib go1.24.4.
- **Aliases (merged):** CVE-2025-68121.
- **Citation:** findings.json (grype export), work item record in `audit/work-items.json`.

### F2 — Distro-backport check

Not applicable (statically linked Go binary, not a distro package).

### F3 — Component presence

- **Output (verbatim, trimmed):**
```
$ go version -m usr/sbin/gosu
usr/sbin/gosu: go1.24.4
	path	github.com/tianon/gosu
	build	-trimpath=true ...
```
- **Interpretation:** single Go binary, stdlib go1.24.4, extracted from the pinned image via `crane export`.

### F4 — Advisory intelligence

- **Source:** OSV GO-2026-4337
- **Output (verbatim, trimmed):**
```
Unexpected session resumption in crypto/tls
During session resumption in crypto/tls, if the underlying Config has its ClientCAs or RootCAs fields mutated between the initial handshake and the resumed handshake, the resumed handshake may succeed when it should have failed. This may happen when a user calls Config.Clone and mutates the returned Config, or uses Config.GetConfigForClient. This can cause a client to resume a session with a server that it would not have resumed with during the initial handshake, or cause a server to resume a session with a client that it would not have resumed with during the initial handshake.
```

### F5 — Usage analysis (govulncheck binary mode — decisive)

- **Command / source:**
```bash
govulncheck -mode binary -show verbose usr/sbin/gosu
```
- **Output (verbatim, trimmed):**
```
Vulnerability #20: GO-2026-4337
    Unexpected session resumption in crypto/tls
  More info: https://pkg.go.dev/vuln/GO-2026-4337
  Standard library
    Found in: stdlib@go1.24.4
    Fixed in: stdlib@go1.24.13
[…]
Your code is affected by 2 vulnerabilities from the Go standard library.
This scan also found 4 vulnerabilities in packages you import and 32
vulnerabilities in modules you require, but your code doesn't appear to call
these vulnerabilities.
```
- **Interpretation:** finding sits in 'Module Results' — the vulnerable stdlib package is not even linked into the binary (module-level finding only). Not reachable.
- **Citation:** full output preserved at `audit/govulncheck-gosu-verbose.txt`.

### F6 — Runtime & deployment config context

- **Interpretation:** gosu is invoked by s6 service scripts to drop privileges (`s6-setuidgid`/gosu pattern) with fixed, operator-trusted arguments; it processes no network or document input.

## G6 check

Interface-dispatch over-approximation works in the safe direction here: binary-mode govulncheck over-approximates reachability, and still finds no path; module-level findings mean the code is not linked at all. Note: the same scan surfaced two NON-queue vulns with reachable symbols (GO-2026-4602 os.File.ReadDir, GO-2025-3956 exec.LookPath) — reported in the run summary as follow-ups.

## Caveats & revisit triggers

- Scoped to /usr/sbin/gosu only (the sole Go binary; repo-level analysis of other binaries not applicable).
- Recheck if additional Go binaries are added to the image.

## Remediation

None required for this advisory. Hygiene: update gosu to a build on Go ≥1.24.13, 1.25.7, 1.26.0-rc.3 at next base refresh (also clears the two reachable non-queue findings).
