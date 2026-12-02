#!/usr/bin/env bash
set -euo pipefail

# Builds the body of the weekly CI tracking issue.
#
# Arguments:
#   1: result of the CI gate job ("success", "failure", "cancelled", ...)
#   2: advisory exceptions document
#   3: current UTC date (YYYY-MM-DD)
#   4: horizon in days for the expiry warning
#   5: URL of the workflow run (optional, used only in the text)
#
# Output: Markdown on stdout when there is something to report, nothing
# otherwise. The exit status is 0 in both cases; only malformed arguments fail.
#
# Invariant: an exception is reported when it has expired or expires within
# the horizon, so the maintainer is warned before the release gate starts
# failing.

gate_result="${1:?gate result is required}"
exceptions_file="${2:?exceptions file is required}"
today_utc="${3:?current date is required}"
horizon_days="${4:?horizon in days is required}"
run_url="${5:-}"

if [[ ! "$today_utc" =~ ^20[0-9]{2}-[0-9]{2}-[0-9]{2}$ ]]; then
  echo "current date must be YYYY-MM-DD, got: $today_utc" >&2
  exit 1
fi
if [[ ! "$horizon_days" =~ ^[0-9]+$ ]]; then
  echo "horizon must be a whole number of days, got: $horizon_days" >&2
  exit 1
fi

script_dir="$(cd "$(dirname "$0")" && pwd)"
horizon_date="$(date -u -d "${today_utc} + ${horizon_days} days" +%F)"

# The expiry checker treats its date argument as "today". Evaluating it at the
# horizon date lists every exception that expires before that date.
expiring="$(
  bash "$script_dir/check_advisory_exception_expiry.sh" "$exceptions_file" "$horizon_date" 2>&1 |
    grep ' expired on ' |
    sed 's/ expired on / expires on /' || true
)"

gate_failed=false
if [[ "$gate_result" != "success" && "$gate_result" != "skipped" ]]; then
  gate_failed=true
fi

if [[ "$gate_failed" == false && -z "$expiring" ]]; then
  exit 0
fi

echo "## Weekly CI report - ${today_utc}"
echo ""
if [[ "$gate_failed" == true ]]; then
  echo "### Scheduled CI run did not pass"
  echo ""
  echo "The CI gate finished with result \`${gate_result}\`. \`main\` is not releasable until this is fixed."
  if [[ -n "$run_url" ]]; then
    echo ""
    echo "Run: ${run_url}"
  fi
  echo ""
fi
if [[ -n "$expiring" ]]; then
  echo "### Advisory exceptions expiring before ${horizon_date}"
  echo ""
  while IFS= read -r line; do
    echo "- ${line}"
  done <<<"$expiring"
  echo ""
  echo "Renew or remove each one in \`docs/security-advisory-exceptions.md\`, \`.cargo/audit.toml\` and \`deny.toml\`. The release gate fails the day after an exception expires."
  echo ""
fi
