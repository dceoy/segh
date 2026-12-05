#!/usr/bin/env bash
# Snapshot the segh-specific credential boundary of organization-scan.yml.
# Generic workflow correctness and hardening are delegated to actionlint and
# zizmor. Any boundary change must update the reviewed expected snapshot.

set -euo pipefail

readonly root=${1:-.}
readonly expected="$root/tests/fixtures/workflow-boundary.json"

# shellcheck disable=SC2016 # The yq program is intentionally single-quoted.
yq -o=json --yaml-fix-merge-anchor-to-spec=true '
  explode(.) | {
    "permissions": {
      "workflow": .permissions,
      "plan": .jobs.plan.permissions,
      "scan": .jobs.scan.permissions,
      "publish-dashboard": .jobs["publish-dashboard"].permissions
    },
    "plan-token": (.jobs.plan.steps[] | select(.id == "app-token") | .with),
    "target-token": (.jobs.scan.steps[] | select(.id == "target-token") | .with),
    "target-checkout": (.jobs.scan.steps[] | select(.id == "checkout") | .with),
    "scorecard-token": (.jobs.scan.steps[] | select(.id == "scorecard") | .env.SEGH_TARGET_SCORECARD_TOKEN),
    "target-token-reference-count":
      ([.. | select(tag == "!!str" and contains("steps.target-token.outputs.token"))] | length),
    "trusted-toolchain": (.jobs.scan.steps[] | select(.id == "tools") | .with.working_directory),
    "publisher-private-guard": .jobs["publish-dashboard"].steps[0],
    "publisher-credential-references":
      [.jobs["publish-dashboard"] | .. | select(tag == "!!str" and test("secrets\.|SEGH_ORG_SCAN_APP_|target-token"))],
    "issue-writers-with-scan-credentials":
      [.jobs[] | select(.permissions.issues == "write") | .. | select(tag == "!!str" and contains("SEGH_ORG_SCAN_APP_"))]
  }' "$root/.github/workflows/organization-scan.yml" | diff -u "$expected" -

printf 'workflow credential boundary matches the reviewed snapshot\n'
