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
regression:   PENDING — needs re-freeze at the edit SHA + fresh blind Runner on the pilot-03 bundle (18-key
              core set). Accept only if expat/django/pillow flip to `affected` AND the 10 correct
              `not_affected` verdicts stay put (guard against a rubber-stamp regression).
outcome:      proposed (not yet accepted — awaiting re-run per §5)
