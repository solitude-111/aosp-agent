#!/usr/bin/env bash
# User-manual donor history deepening. The agent NEVER runs this script:
# it performs a network fetch, which is reserved for the human operator
# (AGENTS.md red line 1 / adaptation plan P2.1).
#
# Usage:
#   bash scripts/deepen_donor.sh <donor-git/frameworks-base.git> <remote-url> <target_commit>
# Set BRANCH to the donor branch when it differs from main.
set -euo pipefail

DONOR="${1:?usage: deepen_donor.sh <donor .git> <remote-url> <target_commit>}"
REMOTE="${2:?missing remote url}"
TARGET="${3:?missing target commit}"
BRANCH="${BRANCH:-main}"

if [ ! -d "$DONOR" ]; then
    echo "donor git dir not found: $DONOR" >&2
    exit 1
fi

# frameworks/base full history is ~1-2 GB. --shallow-since pulls only the
# range needed to cover target..source_parent (the Android 12 baseline was
# cut 2021-08-24), avoids --unshallow's full-history cost, and does not
# error when the store is already sufficiently deep.
git --git-dir="$DONOR" fetch --shallow-since=2021-08-24 -- "$REMOTE" "$BRANCH"

if git --git-dir="$DONOR" rev-parse --verify --end-of-options "$TARGET^{commit}" >/dev/null 2>&1; then
    printf 'Review the fetched range with:\n  git --git-dir=%q log --oneline %q\n' "$DONOR" "$TARGET..FETCH_HEAD"
else
    printf 'Fetch completed. The target commit is still unavailable: %s\n' "$TARGET" >&2
    exit 1
fi
