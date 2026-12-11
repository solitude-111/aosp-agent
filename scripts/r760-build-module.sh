#!/bin/bash
# Backwards-compatible entry point for older case configurations.
exec "$(dirname -- "$0")/module-build-r760.sh" "$@"
