#!/usr/bin/env bash
set -u
cd "$(dirname "$0")/.."

if ! command -v gh >/dev/null 2>&1; then
  echo "ci-watch: gh is not installed, cannot reach GitHub Actions; running the local fallback now"
  LANTERN_CI_TRIGGER=github-unavailable exec scripts/ci-local.sh
fi

INFO="$(gh run list --branch main --limit 1 --json status,conclusion --jq '.[0] | ((.status // "none") + " " + (.conclusion // "none"))' 2>/dev/null)"
if [ $? -ne 0 ] || [ -z "$INFO" ] || [ "$INFO" = "none none" ]; then
  echo "ci-watch: cannot read GitHub Actions (auth, network, or no runs); running the local fallback now"
  LANTERN_CI_TRIGGER=github-unavailable exec scripts/ci-local.sh
fi

RUN_STATUS="${INFO%% *}"
RUN_CONCLUSION="${INFO#* }"
echo "ci-watch: latest run on main: status=$RUN_STATUS conclusion=$RUN_CONCLUSION"

if [ "$RUN_STATUS" = "completed" ] && [ "$RUN_CONCLUSION" != "success" ]; then
  echo "ci-watch: GitHub CI on main is $RUN_CONCLUSION; running the local fallback now"
  LANTERN_CI_TRIGGER=github-failed exec scripts/ci-local.sh
fi

echo "ci-watch: no local fallback needed (run is $RUN_STATUS/$RUN_CONCLUSION)"
