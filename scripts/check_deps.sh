#!/usr/bin/env bash
set -euo pipefail
ok=1
for cmd in git syft trivy; do
  if command -v "$cmd" >/dev/null 2>&1; then
    echo "OK: $cmd ($($cmd version 2>/dev/null | head -1 || true))"
  else
    echo "MISSING: $cmd"
    ok=0
  fi
done
exit $ok
