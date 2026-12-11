#!/usr/bin/env bash
# Real-image round for PR #3866 (#3861): claude and gemini are handed their prompt on stdin.
# Run by the OWNER only: it launches the live `claude` and `gemini` CLIs.
# Usage: bash devtools/round-3866/round.sh [--only=<case,case>] [--no-control] [--no-claude-large] [--list]
# README.md beside this file says what each case proves and what it costs.
set -u
COMMIT=0fa4f1921a25fdaa7982609b2410fc508224964a
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
WORKTREE="$HERE/worktree"

say() { printf '%s\n' "$*"; }
die() { say "round: $*" >&2; exit 2; }

REPO="${PANO_REPO:-$(git -C "$HERE" rev-parse --show-toplevel 2>/dev/null)}"
[ -n "$REPO" ] || die "not inside a panopticon checkout; set PANO_REPO to one"

# No network: the commit must already be in this checkout.
if ! git -C "$REPO" cat-file -e "$COMMIT^{commit}" 2>/dev/null; then
  die "commit $COMMIT is not in $REPO. Fetch it yourself, then run this again:
    git -C \"$REPO\" fetch origin claudia/3861-prompt-on-stdin"
fi

# A clean worktree of exactly that commit, made here. One left by an earlier run is replaced.
if [ -e "$WORKTREE" ]; then
  git -C "$REPO" worktree remove --force "$WORKTREE" >/dev/null 2>&1 || rm -rf "$WORKTREE"
  git -C "$REPO" worktree prune >/dev/null 2>&1
fi
git -C "$REPO" worktree add --detach "$WORKTREE" "$COMMIT" >/dev/null 2>&1 \
  || die "could not create the worktree at $WORKTREE"
[ "$(git -C "$WORKTREE" rev-parse HEAD)" = "$COMMIT" ] || die "the worktree is not at $COMMIT"
[ -z "$(git -C "$WORKTREE" status --porcelain)" ] || die "the worktree is not clean"

# Python 3.11 or newer (the repo's floor). Standard library only: nothing is installed.
PY=""
for cand in "${PYTHON:-}" python3.14 python3.13 python3.12 python3.11 python3; do
  [ -n "$cand" ] || continue
  if command -v "$cand" >/dev/null 2>&1 && \
     "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
    PY="$cand"; break
  fi
done
[ -n "$PY" ] || die "no Python 3.11+ found; set PYTHON to one"

# Fresh state and scratch, removed on exit. The run's target, run folders and gemini's
# per-run home (which holds a copy of the login files, as in production) live here and
# are never copied into the evidence folder.
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/pano-3866-round.XXXXXX")" || die "mktemp failed"
trap 'rm -rf "$SCRATCH"' EXIT
export PANOPTICON_STATE_DIR="$SCRATCH/state"
mkdir -p "$PANOPTICON_STATE_DIR"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
EVIDENCE="$HERE/evidence/$STAMP"
mkdir -p "$EVIDENCE"

PYTHONDONTWRITEBYTECODE=1 "$PY" "$HERE/round.py" \
  --worktree "$WORKTREE" --scratch "$SCRATCH" --evidence "$EVIDENCE" --commit "$COMMIT" "$@"
rc=$?
git -C "$REPO" worktree remove --force "$WORKTREE" >/dev/null 2>&1
say "evidence: $EVIDENCE"
exit $rc
