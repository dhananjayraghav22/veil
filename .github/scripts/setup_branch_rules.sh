#!/usr/bin/env bash
# Make the CI checks mandatory on main: every change must come through a pull request,
# and "all-tests-passed" and "pr-description" must pass before it can be merged.
#
# Usage: .github/scripts/setup_branch_rules.sh OWNER/REPO
# Needs the GitHub CLI (gh) logged in with admin rights on the repo.
# Note: GitHub only enforces these rules on private repos with a paid plan (Pro/Team);
# on public repos they work on the free plan.
set -euo pipefail
repo="${1:?usage: $0 OWNER/REPO}"

gh api --method POST "repos/$repo/rulesets" --input - <<'JSON'
{
  "name": "main: tests and PR description required",
  "target": "branch",
  "enforcement": "active",
  "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "pull_request",
      "parameters": {
        "required_approving_review_count": 0,
        "dismiss_stale_reviews_on_push": false,
        "require_code_owner_review": false,
        "require_last_push_approval": false,
        "required_review_thread_resolution": false
      } },
    { "type": "required_status_checks",
      "parameters": {
        "strict_required_status_checks_policy": true,
        "required_status_checks": [
          { "context": "all-tests-passed" },
          { "context": "pr-description" }
        ]
      } }
  ]
}
JSON
echo "Ruleset created on $repo."
