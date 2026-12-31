#!/usr/bin/env bash
set -u
cd "$(dirname "$0")/.."
mkdir -p .ci
TRIGGER="${LANTERN_CI_TRIGGER:-manual}"
STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
FAILED=0

echo "== ci-local: mirror of .github/workflows/ci.yml (fmt advisory, tests blocking, browser tool matrix gated as in CI)"
export LANTERN_SKIP_BROWSER_E2E=1
if cargo fmt --all -- --check >/dev/null 2>&1; then
  echo "   fmt: clean (advisory step, CI would continue anyway)"
else
  echo "   fmt: drift (advisory step, does not fail this run)"
fi

echo "== ci-local: cargo test --workspace"
if ! cargo test --workspace --quiet; then
  FAILED=1
fi

FINISHED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
PASSED=1
[ "$FAILED" = 1 ] && PASSED=0
printf '{"started": "%s", "finished": "%s", "passed": %s, "failed": %s, "trigger": "%s"}\n' \
  "$STARTED" "$FINISHED" "$PASSED" "$FAILED" "$TRIGGER" > .ci/last-local-run.json
echo "== ci-local: wrote .ci/last-local-run.json"
cat .ci/last-local-run.json
exit "$FAILED"
