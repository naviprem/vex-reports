#!/usr/bin/env bash
#
# freeze-skill.sh — scaffold an isolated Runner workspace for one pilot.
#
# Copies the current vex-draft skill into a directory OUTSIDE this repo, stamps
# the exact git SHA under test, and lays out triage-input/ + vex-out/. The Runner
# session MUST be opened inside that directory so it has no filesystem path to
# eval/, docs/pilot/, or the protocol — the contamination guard in
# docs/pilot/learning-loop-protocol.md §2 ("three separated contexts").
#
# Usage:
#   scripts/freeze-skill.sh <pilot-slug> [--trackers <dir>]
#   e.g. scripts/freeze-skill.sh pilot-NN-<app>-<distro>
#
# --trackers <dir> pins a distro-tracker snapshot into the bundle. Pass the
# PREVIOUS run's triage-input/trackers/ when re-running a pilot, so the ladder's
# F2 rung reads frozen data instead of the live tracker. Without it, the Runner
# queries the tracker live and the run is only comparable to others from the same
# day — the drift that invalidated part of the pilot-03 v2 comparison.
#
# Override the destination root with TRIAGE_RUNS_ROOT (default: ~/triage-runs).

set -euo pipefail

usage() { echo "usage: $0 <pilot-slug> [--trackers <dir>]   e.g. $0 pilot-NN-<app>-<distro>" >&2; exit 1; }
[ "$#" -ge 1 ] || usage
SLUG="$1"; shift
PINNED_TRACKERS=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --trackers) [ "$#" -ge 2 ] || usage; PINNED_TRACKERS="$2"; shift 2 ;;
    *) usage ;;
  esac
done
if [ -n "$PINNED_TRACKERS" ] && [ ! -d "$PINNED_TRACKERS" ]; then
  echo "error: --trackers path is not a directory: $PINNED_TRACKERS" >&2; exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SKILL_SRC="$REPO_ROOT/vuln-triage"
RUNS_ROOT="${TRIAGE_RUNS_ROOT:-$HOME/triage-runs}"
DEST="$RUNS_ROOT/$SLUG"

[ -d "$SKILL_SRC" ] || { echo "error: skill source not found at $SKILL_SRC" >&2; exit 1; }
[ -e "$DEST" ]      && { echo "error: $DEST already exists — pick a new slug or remove it" >&2; exit 1; }

# Refuse to freeze an unreproducible skill: the version under test must be a
# committed one (protocol: every accepted edit is a commit).
if [ -n "$(git -C "$REPO_ROOT" status --porcelain -- "$SKILL_SRC")" ]; then
  echo "error: vuln-triage/ has uncommitted changes — commit the skill before freezing" >&2
  echo "       (a frozen skill must be reproducible from a git SHA)" >&2
  exit 1
fi

SHA="$(git -C "$REPO_ROOT" rev-parse HEAD)"
SHORT="$(git -C "$REPO_ROOT" rev-parse --short HEAD)"
SUBJECT="$(git -C "$REPO_ROOT" log -1 --pretty=%s)"
STAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

mkdir -p "$DEST/skill" "$DEST/triage-input/trackers" "$DEST/vex-out"

# Pin the distro-tracker snapshot, if one was supplied.
if [ -n "$PINNED_TRACKERS" ]; then
  cp -R "$PINNED_TRACKERS/." "$DEST/triage-input/trackers/"
  # Carry the original snapshot date forward rather than stamping today's:
  # re-pinning does not re-fetch, and a fresh date here would be a lie.
  if [ -f "$PINNED_TRACKERS/SNAPSHOT.md" ]; then
    PIN_NOTE="re-pinned from $PINNED_TRACKERS at $STAMP (original fetch date preserved in the copied SNAPSHOT.md)"
    printf '\n> Re-pinned into `%s` at %s. Fetch date above is the ORIGINAL fetch, not this copy.\n' \
      "$SLUG" "$STAMP" >> "$DEST/triage-input/trackers/SNAPSHOT.md"
  else
    PIN_NOTE="pinned from $PINNED_TRACKERS at $STAMP (source carried no SNAPSHOT.md — fetch date UNKNOWN)"
    cat > "$DEST/triage-input/trackers/SNAPSHOT.md" <<EOF
# Tracker snapshot — provenance INCOMPLETE

Copied from \`$PINNED_TRACKERS\` at $STAMP. The source directory carried no
SNAPSHOT.md, so **the original fetch date is unknown**. Treat F2 verdicts from
this snapshot as undated: they cannot anchor a re-run comparison until the fetch
date is established.
EOF
  fi
else
  PIN_NOTE="none — Runner will query trackers LIVE (run is only comparable to same-day runs)"
  cat > "$DEST/triage-input/trackers/README.md" <<EOF
# No tracker snapshot pinned

This bundle has no frozen distro-tracker data, so the F2 rung will query the live
tracker. That is correct for a **first** run of a pilot: live data is what a real
developer would get.

It is NOT correct for a re-run being compared against an earlier one. Trackers
publish fixes continuously, so a verdict can change between runs for reasons that
have nothing to do with the skill under test. To pin, capture the tracker data from
the first run into a directory with a SNAPSHOT.md recording the fetch date, then:

    scripts/freeze-skill.sh <slug> --trackers <that-dir>
EOF
fi

# Freeze the whole plugin tree so references/ relative paths resolve as in prod.
cp -R "$SKILL_SRC/." "$DEST/skill/"

cat > "$DEST/FROZEN.md" <<EOF
# Frozen skill under test — $SLUG

| field | value |
|---|---|
| skill_sha | \`$SHA\` |
| skill_sha_short | \`$SHORT\` |
| commit_subject | $SUBJECT |
| frozen_at | $STAMP |
| source | $SKILL_SRC |
| tracker_pin | $PIN_NOTE |

The skill in \`./skill/\` is a point-in-time copy of the above commit. Do not edit
it here — loop edits happen in the repo and are re-frozen into a new pilot dir.
EOF

cat > "$DEST/RUNNER-README.md" <<EOF
# Runner workspace — $SLUG

You are the **Runner** (learning-loop-protocol §2). Your only inputs are the
frozen skill in \`./skill/\` and the bundle in \`./triage-input/\`. You have no
access to expected verdicts, pilot reports, or the protocol — do not seek them.

## Job
Execute the vex-draft skill (\`./skill/skills/vex-draft/SKILL.md\`) on the findings
in \`./triage-input/\`. Walk the evidence ladder per the skill, emit one evidence
file per canonical vulnerability per component copy, the CSAF draft(s), and the
summary verdict table. Write everything to \`./vex-out/\` (pilot mode, F9).

## Do not
- Read anything outside this directory to look up an expected answer.
- Guess \`not_affected\` without positive citable evidence (guardrail G1).
- Query a distro tracker over the network if \`triage-input/trackers/\` holds a
  pinned snapshot — read the snapshot instead, and cite its fetch date. Live and
  pinned data disagreeing is the point: the snapshot is what this run is defined
  against.
EOF

cat > "$DEST/triage-input/README.md" <<EOF
# Drop the input bundle here (see SKILL.md "Inputs")

- \`findings.json\` — scanner export (grype JSON acceptable) with CVE, package,
  installed version, severity, scanner sources, image reference.
- Image reference — registry URI + digest, recorded below (inspected via
  crane/syft from the registry; no Docker daemon needed).
- Application repo — checked out here (or a sibling path) **at the commit the
  image was built from**.
- Deploy config — Dockerfile / Helm values / chart, in the repo or a given path.
- \`trackers/\` — distro security-tracker data. **If this directory contains a
  snapshot, use it as the F2 source instead of querying the tracker over the
  network**, and cite it as \`trackers/<file>\` plus the fetch date from
  \`trackers/SNAPSHOT.md\`. It is a point-in-time capture, pinned so this run is
  reproducible. If it holds only a README saying nothing is pinned, query the
  tracker live as normal and record the date you fetched.

image: <registry-uri>@sha256:<digest>
repo_commit: <sha> (+ how repo<->image mapping was verified)
tracker_pin: $PIN_NOTE
EOF

echo "Runner workspace scaffolded:"
echo "  $DEST"
echo "  skill SHA:   $SHORT ($SUBJECT)"
echo "  tracker pin: $PIN_NOTE"
echo
echo "next:"
echo "  1. drop the input bundle into $DEST/triage-input/"
echo "  2. open a FRESH terminal:  cd '$DEST' && claude"
echo "  3. run the skill; output lands in $DEST/vex-out/"
echo "  4. copy vex-out/ CONTENTS back to the repo's eval/runs/$SLUG/ to grade"
if [ -z "$PINNED_TRACKERS" ]; then
  echo
  echo "note: no tracker snapshot pinned — F2 will read LIVE tracker data."
  echo "      Fine for a first run. For a re-run you intend to COMPARE against an"
  echo "      earlier one, pin the earlier run's snapshot instead:"
  echo "        $0 $SLUG --trackers <prev-run>/triage-input/trackers"
fi
