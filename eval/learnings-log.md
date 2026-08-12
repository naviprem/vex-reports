# Learnings Log — vex-draft SKILL.md

Append-only (protocol §1). One entry per miss, in order. Never rewrite history —
a reverted edit stays logged, because "we tried X and it regressed Y" is durable.

Entry template:

```
## <date> — pilot <n> — <finding id>
symptom:      <what the runner got wrong, with the score it earned>
root_cause:   <why — the failure CLASS, not the one CVE>
rule:         <the generalized SKILL.md edit proposed (no CVE/package/project names)>
skill_diff:   <section touched + one-line summary of the change>
regression:   <core-set result: pass / which entries moved>
outcome:      accepted | reverted (+ why)
```

---

## 2026-07-06 — pilot 3 — CVE-2025-59375 (expat) · GHSA-frmv-pr5f-9mcr (django) · GHSA-whj4-6x5x-4v2j (pillow)
symptom:      3× false `not_affected` where key was `affected` (high confidence) → −10 each; pilot fails
              regardless of totals (15/18 verdicts otherwise correct, ~+28 credit). django cleared a
              Critical core-ORM SQLi; expat cleared a stdlib parser; pillow cleared an untrusted image
              decoder — all with the same move.
root_cause:   FAILURE CLASS — G1 under-discharge in the reachability direction on high-fan-in components.
              The skill returned `not_affected` after spot-checking the *visible* sinks and asserting the
              trigger "cannot reach" them, without proving non-reachability across all paths. Two of three
              evidence files carried an explicit incompleteness caveat ("not exhaustively audited",
              "reviewer should double-check") and returned `not_affected` anyway. pillow leaned on a MIME
              allowlist while the vulnerable decoder auto-detects format independently of declared type.
rule:         Add an F5 "exhaustiveness gate" for the `not_affected` direction: for a core framework, a
              broadly-linked stdlib/language parser, or a format-auto-detecting input decoder, an F5
              clearance requires exhaustive path enumeration, not a visible-sink survey. Any incompleteness
              caveat in the evidence blocks `not_affected` (→ affected/under_investigation). A declared-type
              allowlist discharges reachability only if it gates every sink AND the sink keys on the same
              type (magic-byte sniffing defeats it). Mode B must prove the precondition absent *everywhere*.
skill_diff:   SKILL.md F5 — new "Exhaustiveness gate on an F5 `not_affected`" block before F6. Also reworded
              eval/suite/CVE-2025-59375__expat…: anchor reframed from a positive-reachability assertion (which
              the runner rebutted by grep) to the G1 burden argument that actually carries the verdict; stays
              `affected`/high. No other key changed.
regression:   FAILED both gate conditions — v2 blind re-run at 76fc324 (eval/runs/pilot-03-paperless-debian-v2).
              django still `not_affected` (−10 stands); 7 of the 10 correct `not_affected` verdicts flipped to
              `affected` (−2 each). Suite total −4, worse than v1's −2. Full analysis in the 2026-08-05 entry.
outcome:      REVERTED (see 2026-08-05 entry) — the rubber-stamp regression the gate condition was written
              to catch is exactly what happened.

---

## 2026-08-05 — pilot 3 (v2 re-run) — regression result for the F5 exhaustiveness gate
symptom:      The 76fc324 edit failed the §5 acceptance gate on BOTH conditions. Suite total −4 (v1: −2).
              (1) Motivating failure NOT fixed: django is still a false `not_affected` (−10 stands).
                  pillow flipped correctly (+2). expat flipped too, but NOT because of the edit — see confound.
              (2) Seven regressions: perl, glib2.0, urllib3, msgpack, tornado, cryptography, pyjwt all went
                  `not_affected` → `affected` (−2 each). Run-wide, `not_affected` collapsed 110 → 38 and
                  `under_investigation` 8 → 0.
root_cause:   TWO failure classes, opposite directions, from one rule.
              (a) SELF-CERTIFIED EXHAUSTIVENESS. The gate keys on the *presence of a hedge*, so the Runner
                  removed the hedge instead of closing the hole. Its django evidence asserts "exhaustive grep
                  across the full application source … no sampling … satisfying the skill's bar", but the
                  search was scoped to the app repo only — site-packages was never searched, so django-filter
                  (whose entire job is turning user query params into ORM filter kwargs) sat outside it. A
                  confident claim passes a caveat-detector that a truthful one fails. The rule as written
                  rewards rhetoric over scope.
              (b) BUDGET-AS-VERDICT. Where the Runner *did* stay honest, it read the gate as "anything I did
                  not exhaust → `affected`". Verbatim: "F5 not completed exhaustively … within session time
                  budget; per G1 this stays `affected`" (pyjwt) and "was not traced exhaustively within
                  session scope" (cryptography). On pyjwt it had already found the disproving anchor
                  (hardcoded `algorithms=["RS256"]`, asymmetric-only) and discarded it over one untraced
                  variable call site. An unfinished search became a verdict instead of an
                  `under_investigation` — which is why the honest-residue count went to zero.
rule:         (not yet written — successor edit drafted for review, not applied.) Two requirements the
              replacement must meet: state the SCOPE an exhaustive search must cover (the reachable surface
              includes request-facing third-party libraries, not just first-party source) and require the
              search command + its roots be shown, so a reviewer verifies coverage instead of trusting the
              word "exhaustive"; and route budget-exhaustion to `under_investigation`, never `affected`, so
              tightening the `not_affected` direction cannot buy a −10 with seven −2s.
skill_diff:   none — 76fc324 reverted in full.
regression:   n/a (revert restores the v1 baseline).
outcome:      reverted. One of three motivating misses (pillow) was genuinely fixed by the
              auto-detection/magic-byte clause; that clause is worth recovering in the successor edit.

### Confound recorded — external data drift between v1 and v2

expat's flip to `affected` is NOT attributable to the edit. It resolved at F2: the Debian tracker now shows
a fix at `2.8.2-1~deb13u1`, where at adjudication time (2026-07-05) none existed — which is why the suite key
reads `decisive_rung: F2 (no fix) + F5 (reachable)`. The v2 run is dated 2026-08-05.

`findings.json` was byte-identical (sha256 `ceaa4a1c…`) and the repo commit matched (`05e48b2`), but the
external sources the ladder queries are not frozen. **Re-runs separated in time are not comparable on the
F2-decisive lane.** Protocol implication (needs a §3/§4 amendment, human decision): record a tracker-snapshot
date per F2-decisive suite entry, and either pin a tracker dump for re-runs or re-adjudicate F2 entries whose
snapshot has aged. Also noted: `govulncheck` was absent in the v2 pre-flight (present in v1) — no effect on
the graded 18, but it makes the gosu lane non-comparable too.

**RESOLVED 2026-08-05 (human decision — both measures adopted).** Protocol amended at §1, §3 and §4:
tracker-dependent suite entries now carry `tracker_snapshot` (fetch date · tracker+release · status then ·
`drift_risk: stable|volatile`), and re-runs pin the earlier run's tracker data via
`freeze-skill.sh --trackers`. 10 entries stamped across pilots 1–3; 4 are `volatile` (expat, libheif, perl,
glib2.0) and must be re-checked before any comparison run. expat is marked **stale** — verdict stays
`affected`, but the decisive rung moved F5→F2 when the fix landed, so its anchor needs re-adjudication and
it must be excluded from the v2-vs-v3 comparison. §4 now runs a staleness check ahead of the confidence gate.
This does not change the v2 grade: the edit failed on django (−10) and 7 regressions, none of which are
tracker-dependent.
