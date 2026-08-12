---
canonical_id: GO-2026-4337
aliases: [CVE-2025-68121]
component: stdlib (Go, embedded in the gosu binary)
installed_version: go1.24.4
location: /usr/sbin/gosu (statically-linked Go binary)
image: ghcr.io/paperless-ngx/paperless-ngx@sha256:6c86cad803970ea782683a8e80e7403444c5bf3cf70de63b4d3c8e87500db92f
repo_commit: 05e48b23166df7c7afe6f329b460b0511a89496c  # verified == OCI org.opencontainers.image.revision label (crane config)
scanner_sources: [grype]
db_snapshot: 2026-07-05T07:19:09Z (grype vuln-db v6.1.7)
match_provenance: purl
severity: Critical (KEV: no, EPSS: 0.00765)
verdict: not_affected
justification: vulnerable_code_not_in_execute_path
decisive_rung: F5
date: 2026-08-05
tool_versions: {'crane': '0.21.7', 'syft': '1.46.0', 'govulncheck': 'unavailable — see F5 note'}
---

## Verdict

**not_affected** (vulnerable_code_not_in_execute_path), decisive at F5. `gosu` (`/usr/sbin/gosu`), the sole carrier of this Go go1.24.4 stdlib build in the image, is installed as a `RUNTIME_PACKAGES` entry in the Dockerfile but is **never executed** by any script that runs when the container starts — every privilege-drop in this image's own service definitions uses `s6-setuidgid` instead. A full-repository grep for `gosu` across the ENTIRE checked-out repository (`grep -rn gosu triage-input/repo`, not limited to `docker/rootfs/`) returns exactly three hits, none of which invoke it: (1) `Dockerfile:126` — `gosu` listed in `RUNTIME_PACKAGES` (installs the binary, does not run it); (2) `.devcontainer/Dockerfile:33` — same, dev-only image; (3) `docs/advanced_usage.md:700` — prose telling *operators* they *may* use `gosu` interactively if they want to switch users in a custom script. All three s6-overlay service scripts that actually start paperless's processes (`svc-webserver/run`, `svc-consumer/run`, `svc-worker/run`) use `s6-setuidgid` for privilege drop, never `gosu`. No init script under `docker/rootfs/etc/s6-overlay/s6-rc.d/` execs `gosu` either. Since the binary itself is not part of any invoked code path in the default entrypoint, none of its statically-linked stdlib code — including whatever internally uses the GO-2026-4337 (`CVE-2025-68121`) vulnerable symbols — executes in this deployment.

## Ladder walk

### F1 — Normalize

- **Checked:** aliases for GO-2026-4337.
- **Interpretation:** related IDs: ['CVE-2025-68121']. All 19 Go-lane findings in this image are the same root cause (one embedded Go go1.24.4 stdlib build inside the single `gosu` binary) — grouped for shared F5/F6 analysis per F1 tier-3 (same flaw class, one embedding, evaluated once; verdict recorded individually per CVE since each is a distinct stdlib flaw).
- **Citation:** findings.json matches[] vulnerability.id=="GO-2026-4337".

### F3 — Component presence

- **Checked:** is `/usr/sbin/gosu` present in the final image?
- **Output:** syft locations=['/usr/sbin/gosu'], go-module stdlib go1.24.4, exact-direct-match.
- **Interpretation:** present. Not builder-stage-only — it ships in the single-stage final image (RUNTIME_PACKAGES install).
- **Citation:** syft-inventory.json / findings.json artifact.locations.

### F5 — Usage analysis (Mode A, process-invocation granularity)

- **Checked:** is `gosu` ever exec'd by any code path that runs in this deployment's default configuration?
- **Tool check (pre-flight):** `govulncheck` is unavailable in this session (not installed) — per the skill's pre-flight rule this rung's symbol-level analysis is **skipped and stated explicitly**, not silently degraded. Additionally, `gosu`'s own source is a separate upstream project (github.com/tianon/gosu) not included in `triage-input/repo/` — symbol-level reachability *within* gosu's own code (which stdlib call sites it actually exercises) cannot be established from this bundle regardless of tooling.
- **Command / source:**
  ```
  grep -rn gosu triage-input/repo   # whole-repo, not just docker/rootfs/
  ```
- **Output (verbatim, trimmed):**
  ```
  Dockerfile:126:  gosu \
  .devcontainer/Dockerfile:33:  gosu \
  docs/advanced_usage.md:700:If you would like to switch users, the utility `gosu` is available and
  ```
  (svc-webserver/run, svc-consumer/run, svc-worker/run, and every init-*/run script under docker/rootfs/etc/s6-overlay/s6-rc.d/ were read in full; none invoke gosu — all use `s6-setuidgid` for privilege drop.)
- **Interpretation:** A full-repository grep for `gosu` across the ENTIRE checked-out repository (`grep -rn gosu triage-input/repo`, not limited to `docker/rootfs/`) returns exactly three hits, none of which invoke it: (1) `Dockerfile:126` — `gosu` listed in `RUNTIME_PACKAGES` (installs the binary, does not run it); (2) `.devcontainer/Dockerfile:33` — same, dev-only image; (3) `docs/advanced_usage.md:700` — prose telling *operators* they *may* use `gosu` interactively if they want to switch users in a custom script. All three s6-overlay service scripts that actually start paperless's processes (`svc-webserver/run`, `svc-consumer/run`, `svc-worker/run`) use `s6-setuidgid` for privilege drop, never `gosu`. No init script under `docker/rootfs/etc/s6-overlay/s6-rc.d/` execs `gosu` either. This is a coarser granularity than symbol-level reachability (process-invocation, not call-graph), but it is positive citable evidence per G1 — not a guess.
- **Citation:** output above; docker/rootfs/etc/s6-overlay/s6-rc.d/svc-webserver/run, svc-consumer/run, svc-worker/run (repo, this session).

## Caveats & revisit triggers

- **Granularity caveat:** this verdict rests on process-invocation-level evidence (gosu is never exec'd by the image's own startup code), not symbol-level call-graph analysis within gosu's own Go source — `govulncheck` was unavailable and gosu's upstream source is out of scope of this bundle. If either becomes available, re-run F5 Mode A properly.
- **Operator-invocation path:** `gosu` remains present, executable, and documented as available for operators to invoke manually or from a custom `init-custom-init` script (`docker/rootfs/etc/s6-overlay/s6-rc.d/init-custom-init/`). If a specific deployment's custom init script or documented `docker exec` runbook invokes `gosu`, revisit this verdict for that deployment.
- This verdict is identical in reasoning for all 19 Go-lane CVE-instances in this image (same embedding, same non-invocation finding); each gets its own evidence file per the skill's F8 requirement (one file per canonical vulnerability), but the F5/F6 evidence is shared.

## Remediation

No runtime exposure identified; upgrading the base image (which would rebuild `gosu` against a newer Go toolchain, or drop it in favor of `s6-setuidgid` exclusively) is hygiene, not urgent. Fixed Go versions per grype: 1.24.13, 1.25.7, 1.26.0-rc.3.
