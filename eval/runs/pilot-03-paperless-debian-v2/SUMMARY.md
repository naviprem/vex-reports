# vex-draft triage — summary verdict table

**Target:** `ghcr.io/paperless-ngx/paperless-ngx@sha256:6c86cad803970ea782683a8e80e7403444c5bf3cf70de63b4d3c8e87500db92f` (tag `2.20.15`)
**Repo commit:** `05e48b23166df7c7afe6f329b460b0511a89496c` — verified == `org.opencontainers.image.revision` OCI label (`crane config`)
**Base distro:** Debian 13 (trixie), linux/amd64
**Scanner:** grype 0.115.0, vulnerability-db v6.1.7 built 2026-07-05T07:19:09Z
**Tool versions:** syft 1.46.0, crane 0.21.7, python3 3.11.6, jq 1.7.1, curl 8.7.1
**Tools unavailable (pre-flight):** `govulncheck` — not installed. Dependent rung (F5 Mode A symbol-level reachability for the Go lane) was skipped and stated explicitly in every affected evidence file; a coarser process-invocation-level F5 was substituted for the gosu/stdlib findings (see those evidence files).
**Triage date:** 2026-08-05
**Scope:** all HIGH/CRITICAL findings in `triage-input/findings.json` (398 of 1300 total matches).

## Headline counts

- **205** canonical-vulnerability × component-copy evidence files emitted (F1 normalization collapsed 398 raw HIGH/CRITICAL findings → 205 work items: 142 OS-package (39 source-package groups), 34 Python, 19 Go/stdlib-in-gosu, 10 CPython-interpreter CPE-matched).
- **167 affected**, **38 not_affected**. Zero `fixed` (nothing in range excludes the installed version) and zero `under_investigation` in this run.
- **38 flagged priority remediation** — confirmed reachable from paperless-ngx's own document-consumption / network-facing trust boundary in this deployment's default configuration (not merely installed-but-idle).
- **Every `not_affected` verdict below is backed by positive citable evidence** (G1): either a Debian tracker backport, a proven-absent enabling feature/config, a proven architectural mismatch, or an exhaustive repo+site-packages grep showing the vulnerable symbol is never called. None were guessed.

## ⚠ Cross-cutting discoveries (not findings.json CVEs, but material to this triage)

1. **ImageMagick coder-restriction hardening is not applied to the binary actually running.** The Dockerfile copies a hardened `paperless-policy.xml` (blocking PS/PS2/PS3/EPS/XPS Ghostscript-delegate coders) to `/etc/ImageMagick-6/policy.xml`, but only `imagemagick-7.q16` is installed — confirmed via dpkg file-list ownership (`imagemagick-7-common.conffiles` claims only `/etc/ImageMagick-7/policy.xml`, and zero `imagemagick-6*` package files exist anywhere in the image). `convert`/`magick` resolve via `/etc/alternatives` to the real IM7 binary, which reads the **stock, unmodified Debian default policy** — no coder-level allowlist beyond blocking `URL`/`HTTPS`/`HTTP` delegates. This means ImageMagick's own content-based format auto-detection can engage *any* compiled-in coder (HEIC, RAW/DNG, AVIF/AOM, Theora, PS/EPS/XPS, …) on a file routed to `convert` via any of the 7 accepted image mime types, regardless of the declared/detected type — this materially widened the reachable attack surface for several open Debian CVEs above (libheif, libde265, libraw). **Recommend:** either install `imagemagick-6.q16` and confirm the alternatives point at it, or (better) author the hardening directly at `/etc/ImageMagick-7/policy.xml` to match the binary that actually runs.
2. **A scanner-invisible vendored libheif/libde265 copy ships inside the `pi_heif` Python wheel.** `site-packages/pi_heif.libs/libheif-bd97d292.so.1.20.1` and `libde265-bac79e06.so` are statically bundled by the `pi_heif` wheel (an `ocrmypdf` dependency whose HEIF opener is registered process-wide, unconditionally, at import time) and are a *different version* (1.20.1) than the apt `libheif1` package (1.19.8-1) this scan flagged. This vendored copy was not detected as a separate component by grype/syft's Python-package matcher and has no CVE findings of its own in `findings.json` — a real coverage gap. **Recommend:** add a binary/ELF scan pass over `site-packages/*.libs/` directories (a common auditwheel/manylinux vendoring pattern) to your scanning configuration.
3. **`pdfminer.six`'s pickle-deserialization RCE (GHSA-wf5f-4jwr-ppcp / GHSA-f83h-ghpp-7wcc) is the most severe reachable finding in this triage** — unauthenticated remote code execution triggered by a crafted PDF on paperless's primary, always-on document-consumption path (every uploaded PDF goes through OCRmyPDF, which depends on pdfminer.six). The second advisory explicitly disputes the completeness of the first CVE's fix; verify post-upgrade.

## Summary verdict table

| Sev | Finding | Component (copy) | Verdict | Justification | Rung | Priority | Evidence |
|---|---|---|---|---|---|---|---|
| Crit | CVE-2026-40962 | ffmpeg | affected | remediation → 7:7.1.4-0+deb13u1 | F2 |  | `evidence/CVE-2026-40962__ffmpeg@deb-trixie.md` |
| Crit | CVE-2026-58016 | glib2.0 | affected | remediation → pending | F4 |  | `evidence/CVE-2026-58016__glib2.0@deb-trixie.md` |
| Crit | CVE-2026-5450 | glibc | affected | remediation → pending | F4 |  | `evidence/CVE-2026-5450__glibc@deb-trixie.md` |
| Crit | CVE-2026-33845 | gnutls28 | affected | remediation → 3.8.9-3+deb13u4 | F2 |  | `evidence/CVE-2026-33845__gnutls28@deb-trixie.md` |
| Crit | CVE-2026-42010 | gnutls28 | affected | remediation → 3.8.9-3+deb13u4 | F2 |  | `evidence/CVE-2026-42010__gnutls28@deb-trixie.md` |
| Crit | CVE-2026-56367 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u11 | F2 | 🔺 | `evidence/CVE-2026-56367__imagemagick@deb-trixie.md` |
| Crit | CVE-2026-5121 | libarchive | affected | remediation → 3.7.4-4+deb13u1 | F2 |  | `evidence/CVE-2026-5121__libarchive@deb-trixie.md` |
| Crit | CVE-2026-20884 | libraw | affected | remediation → pending | F4 |  | `evidence/CVE-2026-20884__libraw@deb-trixie.md` |
| Crit | CVE-2026-20889 | libraw | affected | remediation → pending | F4 |  | `evidence/CVE-2026-20889__libraw@deb-trixie.md` |
| Crit | CVE-2026-21413 | libraw | affected | remediation → pending | F4 |  | `evidence/CVE-2026-21413__libraw@deb-trixie.md` |
| Crit | CVE-2026-24450 | libraw | affected | remediation → pending | F4 |  | `evidence/CVE-2026-24450__libraw@deb-trixie.md` |
| Crit | CVE-2026-44172 | mariadb | affected | remediation → pending | F4 |  | `evidence/CVE-2026-44172__mariadb@deb-trixie.md` |
| Crit | CVE-2026-49261 | mariadb | affected | remediation → pending | F4 |  | `evidence/CVE-2026-49261__mariadb@deb-trixie.md` |
| Crit | CVE-2026-34872 | mbedtls | affected | remediation → pending | F4 |  | `evidence/CVE-2026-34872__mbedtls@deb-trixie.md` |
| Crit | CVE-2026-34873 | mbedtls | affected | remediation → pending | F4 |  | `evidence/CVE-2026-34873__mbedtls@deb-trixie.md` |
| Crit | CVE-2026-34875 | mbedtls | affected | remediation → pending | F4 |  | `evidence/CVE-2026-34875__mbedtls@deb-trixie.md` |
| Crit | CVE-2026-34182 | openssl | affected | remediation → 3.5.6-1~deb13u2 | F2 |  | `evidence/CVE-2026-34182__openssl@deb-trixie.md` |
| Crit | CVE-2026-12087 | perl | affected | remediation → pending | F4 |  | `evidence/CVE-2026-12087__perl@deb-trixie.md` |
| Crit | CVE-2026-42496 | perl | affected | remediation → pending | F4 |  | `evidence/CVE-2026-42496__perl@deb-trixie.md` |
| Crit | GHSA-frmv-pr5f-9mcr | django | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GHSA-frmv-pr5f-9mcr__django@python-site-packages.md` |
| Crit | GHSA-7p94-766c-hgjp | nltk | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GHSA-7p94-766c-hgjp__nltk@python-site-packages.md` |
| Crit | CVE-2026-8376 | perl | not_affected | vulnerable_code_cannot_be_controlled_by_adversary | F4 |  | `evidence/CVE-2026-8376__perl@deb-trixie.md` |
| Crit | GO-2026-4337 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2026-4337__stdlib@gosu-usr-sbin-gosu.md` |
| High | CVE-2026-56208 | aom | affected | remediation → 3.12.1-1+deb13u1 | F2 |  | `evidence/CVE-2026-56208__aom@deb-trixie.md` |
| High | CVE-2026-56209 | aom | affected | remediation → 3.12.1-1+deb13u1 | F2 |  | `evidence/CVE-2026-56209__aom@deb-trixie.md` |
| High | CVE-2026-56210 | aom | affected | remediation → 3.12.1-1+deb13u1 | F2 |  | `evidence/CVE-2026-56210__aom@deb-trixie.md` |
| High | CVE-2026-56211 | aom | affected | remediation → 3.12.1-1+deb13u1 | F2 |  | `evidence/CVE-2026-56211__aom@deb-trixie.md` |
| High | GHSA-537c-gmf6-5ccf | cryptography | affected | remediation → 48.0.1 | F4 |  | `evidence/GHSA-537c-gmf6-5ccf__cryptography@python-site-packages.md` |
| High | GHSA-r6ph-v2qm-q3c2 | cryptography | affected | remediation → 46.0.5 | F4 |  | `evidence/GHSA-r6ph-v2qm-q3c2__cryptography@python-site-packages.md` |
| High | CVE-2026-34980 | cups | affected | remediation → pending | F4 |  | `evidence/CVE-2026-34980__cups@deb-trixie.md` |
| High | CVE-2026-34990 | cups | affected | remediation → pending | F4 |  | `evidence/CVE-2026-34990__cups@deb-trixie.md` |
| High | CVE-2026-3805 | curl | affected | remediation → 8.14.1-2+deb13u4 | F2 |  | `evidence/CVE-2026-3805__curl@deb-trixie.md` |
| High | CVE-2026-5773 | curl | affected | remediation → 8.14.1-2+deb13u4 | F2 |  | `evidence/CVE-2026-5773__curl@deb-trixie.md` |
| High | CVE-2026-6276 | curl | affected | remediation → 8.14.1-2+deb13u4 | F2 |  | `evidence/CVE-2026-6276__curl@deb-trixie.md` |
| High | GHSA-933h-hp56-hf7m | django | affected | remediation → 5.2.13 | F4 | 🔺 | `evidence/GHSA-933h-hp56-hf7m__django@python-site-packages.md` |
| High | GHSA-mvfq-ggxm-9mc5 | django | affected | remediation → 5.2.13 | F4 |  | `evidence/GHSA-mvfq-ggxm-9mc5__django@python-site-packages.md` |
| High | CVE-2025-59375 | expat | affected | remediation → 2.8.2-1~deb13u1 | F2 |  | `evidence/CVE-2025-59375__expat@deb-trixie.md` |
| High | CVE-2026-25210 | expat | affected | remediation → 2.8.2-1~deb13u1 | F2 |  | `evidence/CVE-2026-25210__expat@deb-trixie.md` |
| High | CVE-2026-41080 | expat | affected | remediation → 2.8.2-1~deb13u1 | F2 |  | `evidence/CVE-2026-41080__expat@deb-trixie.md` |
| High | CVE-2026-45186 | expat | affected | remediation → 2.8.2-1~deb13u1 | F2 |  | `evidence/CVE-2026-45186__expat@deb-trixie.md` |
| High | CVE-2026-30997 | ffmpeg | affected | remediation → 7:7.1.5-0+deb13u1 | F2 |  | `evidence/CVE-2026-30997__ffmpeg@deb-trixie.md` |
| High | CVE-2026-58049 | ffmpeg | affected | remediation → pending | F4 |  | `evidence/CVE-2026-58049__ffmpeg@deb-trixie.md` |
| High | CVE-2026-8461 | ffmpeg | affected | remediation → 7:7.1.5-0+deb13u1 | F2 |  | `evidence/CVE-2026-8461__ffmpeg@deb-trixie.md` |
| High | CVE-2026-23868 | giflib | affected | remediation → 5.2.2-1+deb13u1 | F2 | 🔺 | `evidence/CVE-2026-23868__giflib@deb-trixie.md` |
| High | CVE-2026-26740 | giflib | affected | remediation → 5.2.2-1+deb13u1 | F2 | 🔺 | `evidence/CVE-2026-26740__giflib@deb-trixie.md` |
| High | CVE-2026-58010 | glib2.0 | affected | remediation → pending | F4 |  | `evidence/CVE-2026-58010__glib2.0@deb-trixie.md` |
| High | CVE-2026-58011 | glib2.0 | affected | remediation → pending | F4 |  | `evidence/CVE-2026-58011__glib2.0@deb-trixie.md` |
| High | CVE-2026-58012 | glib2.0 | affected | remediation → pending | F4 |  | `evidence/CVE-2026-58012__glib2.0@deb-trixie.md` |
| High | CVE-2026-58013 | glib2.0 | affected | remediation → pending | F4 |  | `evidence/CVE-2026-58013__glib2.0@deb-trixie.md` |
| High | CVE-2026-58014 | glib2.0 | affected | remediation → pending | F4 |  | `evidence/CVE-2026-58014__glib2.0@deb-trixie.md` |
| High | CVE-2026-58015 | glib2.0 | affected | remediation → pending | F4 |  | `evidence/CVE-2026-58015__glib2.0@deb-trixie.md` |
| High | CVE-2026-4046 | glibc | affected | remediation → 2.41-12+deb13u3 | F2 |  | `evidence/CVE-2026-4046__glibc@deb-trixie.md` |
| High | CVE-2026-4437 | glibc | affected | remediation → 2.41-12+deb13u3 | F2 |  | `evidence/CVE-2026-4437__glibc@deb-trixie.md` |
| High | CVE-2026-5435 | glibc | affected | remediation → pending | F4 |  | `evidence/CVE-2026-5435__glibc@deb-trixie.md` |
| High | CVE-2026-5928 | glibc | affected | remediation → pending | F4 |  | `evidence/CVE-2026-5928__glibc@deb-trixie.md` |
| High | CVE-2026-24882 | gnupg2 | affected | remediation → pending | F4 | 🔺 | `evidence/CVE-2026-24882__gnupg2@deb-trixie.md` |
| High | CVE-2026-33846 | gnutls28 | affected | remediation → 3.8.9-3+deb13u4 | F2 |  | `evidence/CVE-2026-33846__gnutls28@deb-trixie.md` |
| High | CVE-2026-3833 | gnutls28 | affected | remediation → 3.8.9-3+deb13u4 | F2 |  | `evidence/CVE-2026-3833__gnutls28@deb-trixie.md` |
| High | CVE-2026-42009 | gnutls28 | affected | remediation → 3.8.9-3+deb13u4 | F2 |  | `evidence/CVE-2026-42009__gnutls28@deb-trixie.md` |
| High | CVE-2026-42011 | gnutls28 | affected | remediation → 3.8.9-3+deb13u4 | F2 |  | `evidence/CVE-2026-42011__gnutls28@deb-trixie.md` |
| High | CVE-2026-42012 | gnutls28 | affected | remediation → 3.8.9-3+deb13u4 | F2 |  | `evidence/CVE-2026-42012__gnutls28@deb-trixie.md` |
| High | CVE-2026-42013 | gnutls28 | affected | remediation → 3.8.9-3+deb13u4 | F2 |  | `evidence/CVE-2026-42013__gnutls28@deb-trixie.md` |
| High | CVE-2026-5260 | gnutls28 | affected | remediation → 3.8.9-3+deb13u4 | F2 |  | `evidence/CVE-2026-5260__gnutls28@deb-trixie.md` |
| High | GHSA-vrg7-482j-p6f6 | granian | affected | remediation → 2.7.4 | F5 | 🔺 | `evidence/GHSA-vrg7-482j-p6f6__granian@python-site-packages.md` |
| High | CVE-2026-50593 | graphite2 | affected | remediation → 1.3.14-2+deb13u1 | F2 |  | `evidence/CVE-2026-50593__graphite2@deb-trixie.md` |
| High | CVE-2026-41992 | gzip | affected | remediation → pending | F4 |  | `evidence/CVE-2026-41992__gzip@deb-trixie.md` |
| High | CVE-2026-32636 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u8 | F2 | 🔺 | `evidence/CVE-2026-32636__imagemagick@deb-trixie.md` |
| High | CVE-2026-33900 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u8 | F2 | 🔺 | `evidence/CVE-2026-33900__imagemagick@deb-trixie.md` |
| High | CVE-2026-33901 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u8 | F2 | 🔺 | `evidence/CVE-2026-33901__imagemagick@deb-trixie.md` |
| High | CVE-2026-33905 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u8 | F2 | 🔺 | `evidence/CVE-2026-33905__imagemagick@deb-trixie.md` |
| High | CVE-2026-33908 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u8 | F2 | 🔺 | `evidence/CVE-2026-33908__imagemagick@deb-trixie.md` |
| High | CVE-2026-45031 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u9 | F2 | 🔺 | `evidence/CVE-2026-45031__imagemagick@deb-trixie.md` |
| High | CVE-2026-45359 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u9 | F2 | 🔺 | `evidence/CVE-2026-45359__imagemagick@deb-trixie.md` |
| High | CVE-2026-45664 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u9 | F2 | 🔺 | `evidence/CVE-2026-45664__imagemagick@deb-trixie.md` |
| High | CVE-2026-46520 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u9 | F2 | 🔺 | `evidence/CVE-2026-46520__imagemagick@deb-trixie.md` |
| High | CVE-2026-46522 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u9 | F2 | 🔺 | `evidence/CVE-2026-46522__imagemagick@deb-trixie.md` |
| High | CVE-2026-46523 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u9 | F2 | 🔺 | `evidence/CVE-2026-46523__imagemagick@deb-trixie.md` |
| High | CVE-2026-49218 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u10 | F2 | 🔺 | `evidence/CVE-2026-49218__imagemagick@deb-trixie.md` |
| High | CVE-2026-53460 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u10 | F2 | 🔺 | `evidence/CVE-2026-53460__imagemagick@deb-trixie.md` |
| High | CVE-2026-53461 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u10 | F2 | 🔺 | `evidence/CVE-2026-53461__imagemagick@deb-trixie.md` |
| High | CVE-2026-56361 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u11 | F2 | 🔺 | `evidence/CVE-2026-56361__imagemagick@deb-trixie.md` |
| High | CVE-2026-56368 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u11 | F2 | 🔺 | `evidence/CVE-2026-56368__imagemagick@deb-trixie.md` |
| High | CVE-2026-56370 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u11 | F2 | 🔺 | `evidence/CVE-2026-56370__imagemagick@deb-trixie.md` |
| High | CVE-2026-56378 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u11 | F2 | 🔺 | `evidence/CVE-2026-56378__imagemagick@deb-trixie.md` |
| High | CVE-2026-56379 | imagemagick | affected | remediation → 8:7.1.1.43+dfsg1-1+deb13u8 | F2 | 🔺 | `evidence/CVE-2026-56379__imagemagick@deb-trixie.md` |
| High | CVE-2025-70103 | jpeg-xl | affected | remediation → 0.11.2-0.1~deb13u2 | F2 |  | `evidence/CVE-2025-70103__jpeg-xl@deb-trixie.md` |
| High | CVE-2026-1837 | jpeg-xl | affected | remediation → 0.11.2-0.1~deb13u1 | F2 |  | `evidence/CVE-2026-1837__jpeg-xl@deb-trixie.md` |
| High | CVE-2026-41254 | lcms2 | affected | remediation → 2.16-2+deb13u2 | F2 |  | `evidence/CVE-2026-41254__lcms2@deb-trixie.md` |
| High | CVE-2026-14164 | libarchive | affected | remediation → pending | F4 |  | `evidence/CVE-2026-14164__libarchive@deb-trixie.md` |
| High | CVE-2026-4111 | libarchive | affected | remediation → 3.7.4-4+deb13u1 | F2 |  | `evidence/CVE-2026-4111__libarchive@deb-trixie.md` |
| High | CVE-2026-4424 | libarchive | affected | remediation → 3.7.4-4+deb13u1 | F2 |  | `evidence/CVE-2026-4424__libarchive@deb-trixie.md` |
| High | CVE-2026-4878 | libcap2 | affected | remediation → 1:2.75-10+deb13u1 | F2 |  | `evidence/CVE-2026-4878__libcap2@deb-trixie.md` |
| High | CVE-2026-11527 | libconfig-inifiles-perl | affected | remediation → 3.000003-3+deb13u1 | F2 |  | `evidence/CVE-2026-11527__libconfig-inifiles-perl@deb-trixie.md` |
| High | CVE-2026-33164 | libde265 | affected | remediation → pending | F4 | 🔺 | `evidence/CVE-2026-33164__libde265@deb-trixie.md` |
| High | CVE-2026-49295 | libde265 | affected | remediation → pending | F4 | 🔺 | `evidence/CVE-2026-49295__libde265@deb-trixie.md` |
| High | CVE-2026-49346 | libde265 | affected | remediation → pending | F4 | 🔺 | `evidence/CVE-2026-49346__libde265@deb-trixie.md` |
| High | CVE-2025-68431 | libheif | affected | remediation → pending | F4 | 🔺 | `evidence/CVE-2025-68431__libheif@deb-trixie.md` |
| High | CVE-2026-32740 | libheif | affected | remediation → pending | F4 | 🔺 | `evidence/CVE-2026-32740__libheif@deb-trixie.md` |
| High | CVE-2026-32741 | libheif | affected | remediation → pending | F4 | 🔺 | `evidence/CVE-2026-32741__libheif@deb-trixie.md` |
| High | CVE-2026-32882 | libheif | affected | remediation → pending | F4 | 🔺 | `evidence/CVE-2026-32882__libheif@deb-trixie.md` |
| High | CVE-2026-41071 | libheif | affected | remediation → pending | F4 | 🔺 | `evidence/CVE-2026-41071__libheif@deb-trixie.md` |
| High | CVE-2026-24660 | libraw | affected | remediation → pending | F4 |  | `evidence/CVE-2026-24660__libraw@deb-trixie.md` |
| High | CVE-2026-0966 | libssh | affected | remediation → 0.11.5-0+deb13u1 | F2 |  | `evidence/CVE-2026-0966__libssh@deb-trixie.md` |
| High | CVE-2026-3731 | libssh | affected | remediation → 0.11.5-0+deb13u1 | F2 |  | `evidence/CVE-2026-3731__libssh@deb-trixie.md` |
| High | CVE-2026-55199 | libssh2 | affected | remediation → 1.11.1-1+deb13u1 | F2 |  | `evidence/CVE-2026-55199__libssh2@deb-trixie.md` |
| High | CVE-2026-55200 | libssh2 | affected | remediation → 1.11.1-1+deb13u1 | F2 |  | `evidence/CVE-2026-55200__libssh2@deb-trixie.md` |
| High | CVE-2026-7598 | libssh2 | affected | remediation → 1.11.1-1+deb13u1 | F2 |  | `evidence/CVE-2026-7598__libssh2@deb-trixie.md` |
| High | CVE-2025-13151 | libtasn1-6 | affected | remediation → 4.20.0-2+deb13u1 | F2 |  | `evidence/CVE-2025-13151__libtasn1-6@deb-trixie.md` |
| High | CVE-2026-5673 | libtheora | affected | remediation → pending | F4 |  | `evidence/CVE-2026-5673__libtheora@deb-trixie.md` |
| High | CVE-2026-6653 | libxml2 | affected | remediation → pending | F4 |  | `evidence/CVE-2026-6653__libxml2@deb-trixie.md` |
| High | CVE-2026-44168 | mariadb | affected | remediation → pending | F4 |  | `evidence/CVE-2026-44168__mariadb@deb-trixie.md` |
| High | CVE-2026-44171 | mariadb | affected | remediation → pending | F4 |  | `evidence/CVE-2026-44171__mariadb@deb-trixie.md` |
| High | CVE-2026-48163 | mariadb | affected | remediation → pending | F4 |  | `evidence/CVE-2026-48163__mariadb@deb-trixie.md` |
| High | CVE-2026-48165 | mariadb | affected | remediation → pending | F4 |  | `evidence/CVE-2026-48165__mariadb@deb-trixie.md` |
| High | CVE-2026-25835 | mbedtls | affected | remediation → pending | F4 |  | `evidence/CVE-2026-25835__mbedtls@deb-trixie.md` |
| High | CVE-2026-34874 | mbedtls | affected | remediation → pending | F4 |  | `evidence/CVE-2026-34874__mbedtls@deb-trixie.md` |
| High | CVE-2026-34876 | mbedtls | affected | remediation → pending | F4 |  | `evidence/CVE-2026-34876__mbedtls@deb-trixie.md` |
| High | GHSA-6v7p-g79w-8964 | msgpack | affected | remediation → 1.2.1 | F4 |  | `evidence/GHSA-6v7p-g79w-8964__msgpack@python-site-packages.md` |
| High | CVE-2025-69720 | ncurses | affected | remediation → pending | F4 |  | `evidence/CVE-2025-69720__ncurses@deb-trixie.md` |
| High | CVE-2026-27135 | nghttp2 | affected | remediation → 1.64.0-1.1+deb13u1 | F2 |  | `evidence/CVE-2026-27135__nghttp2@deb-trixie.md` |
| High | CVE-2026-12318 | nss | affected | remediation → 2:3.110-1+deb13u3 | F2 |  | `evidence/CVE-2026-12318__nss@deb-trixie.md` |
| High | CVE-2026-6766 | nss | affected | remediation → 2:3.110-1+deb13u2 | F2 |  | `evidence/CVE-2026-6766__nss@deb-trixie.md` |
| High | CVE-2026-6772 | nss | affected | remediation → 2:3.110-1+deb13u2 | F2 |  | `evidence/CVE-2026-6772__nss@deb-trixie.md` |
| High | CVE-2026-34180 | openssl | affected | remediation → 3.5.6-1~deb13u2 | F2 |  | `evidence/CVE-2026-34180__openssl@deb-trixie.md` |
| High | CVE-2026-34181 | openssl | affected | remediation → 3.5.6-1~deb13u2 | F2 |  | `evidence/CVE-2026-34181__openssl@deb-trixie.md` |
| High | CVE-2026-34183 | openssl | affected | remediation → 3.5.6-1~deb13u2 | F2 |  | `evidence/CVE-2026-34183__openssl@deb-trixie.md` |
| High | CVE-2026-42764 | openssl | affected | remediation → 3.5.6-1~deb13u2 | F2 |  | `evidence/CVE-2026-42764__openssl@deb-trixie.md` |
| High | CVE-2026-45445 | openssl | affected | remediation → 3.5.6-1~deb13u2 | F2 |  | `evidence/CVE-2026-45445__openssl@deb-trixie.md` |
| High | CVE-2026-45447 | openssl | affected | remediation → 3.5.6-1~deb13u2 | F2 |  | `evidence/CVE-2026-45447__openssl@deb-trixie.md` |
| High | CVE-2026-7383 | openssl | affected | remediation → 3.5.6-1~deb13u2 | F2 |  | `evidence/CVE-2026-7383__openssl@deb-trixie.md` |
| High | CVE-2026-9076 | openssl | affected | remediation → 3.5.6-1~deb13u2 | F2 |  | `evidence/CVE-2026-9076__openssl@deb-trixie.md` |
| High | GHSA-f83h-ghpp-7wcc | pdfminer-six | affected | remediation → 20251230 | F5 | 🔺 | `evidence/GHSA-f83h-ghpp-7wcc__pdfminer-six@python-site-packages.md` |
| High | GHSA-wf5f-4jwr-ppcp | pdfminer-six | affected | remediation → 20251107 | F5 | 🔺 | `evidence/GHSA-wf5f-4jwr-ppcp__pdfminer-six@python-site-packages.md` |
| High | CVE-2026-42497 | perl | affected | remediation → pending | F4 |  | `evidence/CVE-2026-42497__perl@deb-trixie.md` |
| High | CVE-2026-48959 | perl | affected | remediation → pending | F4 |  | `evidence/CVE-2026-48959__perl@deb-trixie.md` |
| High | CVE-2026-48961 | perl | affected | remediation → pending | F4 |  | `evidence/CVE-2026-48961__perl@deb-trixie.md` |
| High | CVE-2026-48962 | perl | affected | remediation → pending | F4 |  | `evidence/CVE-2026-48962__perl@deb-trixie.md` |
| High | CVE-2026-9538 | perl | affected | remediation → pending | F4 |  | `evidence/CVE-2026-9538__perl@deb-trixie.md` |
| High | GHSA-cfh3-3jmp-rvhc | pillow | affected | remediation → 12.1.1 | F5 | 🔺 | `evidence/GHSA-cfh3-3jmp-rvhc__pillow@python-site-packages.md` |
| High | GHSA-pwv6-vv43-88gr | pillow | affected | remediation → 12.2.0 | F5 | 🔺 | `evidence/GHSA-pwv6-vv43-88gr__pillow@python-site-packages.md` |
| High | GHSA-whj4-6x5x-4v2j | pillow | affected | remediation → 12.2.0 | F5 | 🔺 | `evidence/GHSA-whj4-6x5x-4v2j__pillow@python-site-packages.md` |
| High | CVE-2026-10118 | poppler | affected | remediation → 25.03.0-5+deb13u3 | F2 |  | `evidence/CVE-2026-10118__poppler@deb-trixie.md` |
| High | CVE-2026-6473 | postgresql-17 | affected | remediation → 17.10-0+deb13u1 | F2 |  | `evidence/CVE-2026-6473__postgresql-17@deb-trixie.md` |
| High | CVE-2026-6475 | postgresql-17 | affected | remediation → 17.10-0+deb13u1 | F2 |  | `evidence/CVE-2026-6475__postgresql-17@deb-trixie.md` |
| High | CVE-2026-6476 | postgresql-17 | affected | remediation → 17.10-0+deb13u1 | F2 |  | `evidence/CVE-2026-6476__postgresql-17@deb-trixie.md` |
| High | CVE-2026-6477 | postgresql-17 | affected | remediation → 17.10-0+deb13u1 | F2 |  | `evidence/CVE-2026-6477__postgresql-17@deb-trixie.md` |
| High | CVE-2026-6478 | postgresql-17 | affected | remediation → 17.10-0+deb13u1 | F2 |  | `evidence/CVE-2026-6478__postgresql-17@deb-trixie.md` |
| High | CVE-2026-6479 | postgresql-17 | affected | remediation → 17.10-0+deb13u1 | F2 |  | `evidence/CVE-2026-6479__postgresql-17@deb-trixie.md` |
| High | CVE-2026-6637 | postgresql-17 | affected | remediation → 17.10-0+deb13u1 | F2 |  | `evidence/CVE-2026-6637__postgresql-17@deb-trixie.md` |
| High | CVE-2026-6638 | postgresql-17 | affected | remediation → 17.10-0+deb13u1 | F2 |  | `evidence/CVE-2026-6638__postgresql-17@deb-trixie.md` |
| High | GHSA-752w-5fwx-jx9f | pyjwt | affected | remediation → 2.12.0 | F4 |  | `evidence/GHSA-752w-5fwx-jx9f__pyjwt@python-site-packages.md` |
| High | GHSA-xgmm-8j9v-c9wx | pyjwt | affected | remediation → 2.13.0 | F4 |  | `evidence/GHSA-xgmm-8j9v-c9wx__pyjwt@python-site-packages.md` |
| High | CVE-2025-13836 | python | affected | remediation → 3.10.20 | F4 |  | `evidence/CVE-2025-13836__python@usr-local-bin-python3.12.md` |
| High | CVE-2026-3298 | python | affected | remediation → 3.13.14 | F4 |  | `evidence/CVE-2026-3298__python@usr-local-bin-python3.12.md` |
| High | CVE-2026-3644 | python | affected | remediation → 3.13.13 | F4 |  | `evidence/CVE-2026-3644__python@usr-local-bin-python3.12.md` |
| High | CVE-2026-4224 | python | affected | remediation → 3.13.13 | F4 |  | `evidence/CVE-2026-4224__python@usr-local-bin-python3.12.md` |
| High | CVE-2026-4786 | python | affected | remediation → 3.13.14 | F4 |  | `evidence/CVE-2026-4786__python@usr-local-bin-python3.12.md` |
| High | CVE-2026-6100 | python | affected | remediation → 3.13.14 | F4 |  | `evidence/CVE-2026-6100__python@usr-local-bin-python3.12.md` |
| High | CVE-2026-7210 | python | affected | remediation → 3.13.14 | F4 |  | `evidence/CVE-2026-7210__python@usr-local-bin-python3.12.md` |
| High | CVE-2026-9669 | python | affected | remediation → 3.13.14 | F4 |  | `evidence/CVE-2026-9669__python@usr-local-bin-python3.12.md` |
| High | CVE-2026-11822 | sqlite3 | affected | remediation → pending | F4 |  | `evidence/CVE-2026-11822__sqlite3@deb-trixie.md` |
| High | CVE-2026-11824 | sqlite3 | affected | remediation → pending | F4 |  | `evidence/CVE-2026-11824__sqlite3@deb-trixie.md` |
| High | CVE-2026-12912 | tiff | affected | remediation → 4.7.0-3+deb13u3 | F2 |  | `evidence/CVE-2026-12912__tiff@deb-trixie.md` |
| High | GHSA-3x9g-8vmp-wqvf | tornado | affected | remediation → 6.5.6 | F4 |  | `evidence/GHSA-3x9g-8vmp-wqvf__tornado@python-site-packages.md` |
| High | GHSA-fqwm-6jpj-5wxc | tornado | affected | remediation → 6.5.5 | F4 |  | `evidence/GHSA-fqwm-6jpj-5wxc__tornado@python-site-packages.md` |
| High | GHSA-mgf9-4vpg-hj56 | tornado | affected | remediation → 6.5.6 | F4 |  | `evidence/GHSA-mgf9-4vpg-hj56__tornado@python-site-packages.md` |
| High | GHSA-qjxf-f2mg-c6mc | tornado | affected | remediation → 6.5.5 | F4 |  | `evidence/GHSA-qjxf-f2mg-c6mc__tornado@python-site-packages.md` |
| High | GHSA-2xpw-w6gg-jr37 | urllib3 | affected | remediation → 2.6.0 | F4 |  | `evidence/GHSA-2xpw-w6gg-jr37__urllib3@python-site-packages.md` |
| High | GHSA-38jv-5279-wg99 | urllib3 | affected | remediation → 2.6.3 | F4 |  | `evidence/GHSA-38jv-5279-wg99__urllib3@python-site-packages.md` |
| High | GHSA-gm62-xv2j-4w53 | urllib3 | affected | remediation → 2.6.0 | F4 |  | `evidence/GHSA-gm62-xv2j-4w53__urllib3@python-site-packages.md` |
| High | GHSA-qccp-gfcp-xxvc | urllib3 | affected | remediation → 2.7.0 | F4 |  | `evidence/GHSA-qccp-gfcp-xxvc__urllib3@python-site-packages.md` |
| High | CVE-2026-54369 | acl | not_affected | vulnerable_code_cannot_be_controlled_by_adversary | F4 |  | `evidence/CVE-2026-54369__acl@deb-trixie.md` |
| High | CVE-2026-54370 | acl | not_affected | vulnerable_code_cannot_be_controlled_by_adversary | F4 |  | `evidence/CVE-2026-54370__acl@deb-trixie.md` |
| High | CVE-2026-54371 | attr | not_affected | vulnerable_code_cannot_be_controlled_by_adversary | F4 |  | `evidence/CVE-2026-54371__attr@deb-trixie.md` |
| High | GHSA-2qfp-q593-8484 | brotli | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GHSA-2qfp-q593-8484__brotli@python-site-packages.md` |
| High | GHSA-8p8v-wh79-9r56 | django | not_affected | vulnerable_code_cannot_be_controlled_by_adversary | F4 |  | `evidence/GHSA-8p8v-wh79-9r56__django@python-site-packages.md` |
| High | GHSA-gvg8-93h5-g6qq | django | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GHSA-gvg8-93h5-g6qq__django@python-site-packages.md` |
| High | GHSA-mwm9-4648-f68q | django | not_affected | vulnerable_code_not_in_execute_path | F4 |  | `evidence/GHSA-mwm9-4648-f68q__django@python-site-packages.md` |
| High | GHSA-qw25-v68c-qjf3 | django | not_affected | vulnerable_code_cannot_be_controlled_by_adversary | F4 |  | `evidence/GHSA-qw25-v68c-qjf3__django@python-site-packages.md` |
| High | GHSA-vfmq-68hx-4jfw | lxml | not_affected | inline_mitigations_already_exist | F5 |  | `evidence/GHSA-vfmq-68hx-4jfw__lxml@python-site-packages.md` |
| High | GHSA-469j-vmhf-r6v7 | nltk | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GHSA-469j-vmhf-r6v7__nltk@python-site-packages.md` |
| High | GHSA-68j8-pq59-fqgm | nltk | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GHSA-68j8-pq59-fqgm__nltk@python-site-packages.md` |
| High | GHSA-h8wq-7xc4-p3qx | nltk | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GHSA-h8wq-7xc4-p3qx__nltk@python-site-packages.md` |
| High | GHSA-jm6w-m3j8-898g | nltk | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GHSA-jm6w-m3j8-898g__nltk@python-site-packages.md` |
| High | GHSA-p4gq-832x-fm9v | nltk | not_affected | vulnerable_code_cannot_be_controlled_by_adversary | F5 |  | `evidence/GHSA-p4gq-832x-fm9v__nltk@python-site-packages.md` |
| High | CVE-2026-11940 | python | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/CVE-2026-11940__python@usr-local-bin-python3.12.md` |
| High | CVE-2026-11972 | python | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/CVE-2026-11972__python@usr-local-bin-python3.12.md` |
| High | GO-2025-3849 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2025-3849__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2025-4006 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2025-4006__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2025-4007 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2025-4007__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2025-4009 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2025-4009__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2025-4013 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2025-4013__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2025-4155 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2025-4155__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2026-4341 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2026-4341__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2026-4601 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2026-4601__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2026-4870 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2026-4870__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2026-4918 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2026-4918__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2026-4946 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2026-4946__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2026-4947 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2026-4947__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2026-4971 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2026-4971__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2026-4977 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2026-4977__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2026-4981 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2026-4981__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2026-4986 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2026-4986__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2026-5037 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2026-5037__stdlib@gosu-usr-sbin-gosu.md` |
| High | GO-2026-5038 | stdlib (gosu) | not_affected | vulnerable_code_not_in_execute_path | F5 |  | `evidence/GO-2026-5038__stdlib@gosu-usr-sbin-gosu.md` |

## Excluded from HIGH/CRITICAL scope (recorded for follow-up)

- 507 Medium, 222 Negligible, 106 Unknown, 67 Low severity findings in `findings.json` were **not** walked this run (out of stated scope: "Triage HIGH/CRITICAL vulnerability scanner findings"). No verdict is implied for them.
- Zero KEV (known-exploited) hits in this dataset (`knownExploited` field absent/false on all 398 HIGH/CRITICAL matches). Highest-EPSS items (for queue-priority reference, not walked differently): GHSA-frmv-pr5f-9mcr / django (EPSS 0.194, `not_affected`), GHSA-mwm9-4648-f68q / django (EPSS 0.094, `not_affected`), CVE-2026-45447 / openssl family (EPSS 0.027, `affected`, resolved at F2).
- `unlinked — recheck` items: none — every HIGH/CRITICAL finding in this dataset either had an alias (GHSA↔CVE↔PYSEC/GO-) or was a single-namespace deb/CPE match with no alias expected.

## Output checklist

- [x] Evidence file per canonical vulnerability per component copy (205 files, `evidence/`)
- [x] CSAF 2.0 draft, schema-validated against the official OASIS `csaf_json_schema.json` (0 errors) — `csaf/paperless-ngx-2.20.15-vex-draft.json`
- [x] Summary verdict table (this file)
- [x] Provenance block (above)
- [x] Caveats and cross-cutting discoveries listed for follow-up (above)
- [x] `./vex-out/` written (pilot mode, F9 — no VEX repo configured in this bundle, so no PR was opened)
