#!/bin/bash
# The controller supplies the exact patch, target repository, HEAD and digest.
# --build-only is called by build_transaction after the patch has been applied.
set -o pipefail
# The server's controlled build profile supplies these paths. They must refer
# to the private prepared view; no host-specific source/output defaults exist.
AOSP="${AOSP_AGENT_SOURCE_ROOT:?configured isolated source root required}"
# envsetup's lunch/setpaths exports OUT=ANDROID_PRODUCT_OUT. Keep the
# controller boundary separate from that mutable Android convenience variable.
readonly AOSP_AGENT_CONTROLLED_OUT_ROOT="${AOSP_AGENT_OUT_DIR:?configured isolated output root required}"
BUILD_TMP="${AOSP_AGENT_TMPDIR:?configured build temporary directory required}"
LUNCH_TARGET="${AOSP_AGENT_LUNCH:?configured product and variant required}"
BUILD_LOCK="${AOSP_AGENT_BUILD_LOCK:?configured build lock required}"
SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
if [ "${1:-}" != "--build-only" ] && [ "${1:-}" != "--baseline" ]; then
  export PYTHONPATH="$SCRIPT_DIR/..${PYTHONPATH:+:$PYTHONPATH}"
  exec "${AOSP_AGENT_PYTHON:-python3}" -m aosp_agent.build_transaction \
    --source-root "$AOSP" --lock "$BUILD_LOCK" \
    -- "$SCRIPT_DIR/module-build-r760.sh" --build-only "$@"
fi
mode="$1"
shift
if [ "$mode" = "--baseline" ]; then
  [ "${AOSP_AGENT_BASELINE_ACTIVE:-}" = 1 ] || { echo "baseline controller contract required" >&2; exit 120; }
else
  [ "${AOSP_AGENT_TRANSACTION_ACTIVE:-}" = 1 ] || { echo "build transaction required" >&2; exit 120; }
fi
export OUT_DIR="$AOSP_AGENT_CONTROLLED_OUT_ROOT"
export TMPDIR="$BUILD_TMP"
mkdir -p "$AOSP_AGENT_CONTROLLED_OUT_ROOT" "$TMPDIR" || exit 120
cd "$AOSP" || exit 120
source build/envsetup.sh || exit 117
lunch "$LUNCH_TARGET" || exit 117
if [ -n "${AOSP_AGENT_EXPECTED_ARCH:-}" ]; then
  actual_arch="$(get_build_var TARGET_ARCH)" || exit 117
  if [ "$actual_arch" != "$AOSP_AGENT_EXPECTED_ARCH" ]; then
    echo "configured architecture differs from lunch target: $actual_arch" >&2
    exit 117
  fi
fi
m
rc=$?
echo "PRODUCT_BUILD_EXIT=$rc"
exit "$rc"
