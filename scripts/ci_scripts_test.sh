#!/usr/bin/env bash
set -euo pipefail

# Exercises scripts/pinned_toolchain.sh and scripts/scheduled_report.sh with
# fixed inputs. Invariants: a floating toolchain channel is never accepted, and
# the weekly report stays silent only when there is nothing to act on.

script_dir="$(cd "$(dirname "$0")" && pwd)"
work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT
failures=0

# Records a failed assertion without stopping, so one run lists every failure.
fail() {
  echo "ci scripts test failed: $1" >&2
  failures=$((failures + 1))
}

# Writes a toolchain fixture and checks whether the parser accepts it and, when
# it does, that it prints the expected channel.
expect_toolchain() {
  local expected="$1" label="$2" content="$3"
  local file="$work_dir/toolchain.toml" output status=0
  printf '%b' "$content" >"$file"
  output="$(bash "$script_dir/pinned_toolchain.sh" "$file" 2>/dev/null)" || status=$?
  if [[ "$expected" == "reject" ]]; then
    [[ "$status" -ne 0 ]] || fail "toolchain: ${label} was accepted as '${output}'"
  else
    [[ "$status" -eq 0 && "$output" == "$expected" ]] ||
      fail "toolchain: ${label} (expected ${expected}, got '${output}', status ${status})"
  fi
}

expect_toolchain "1.100.1" "exact release" '[toolchain]\nchannel = "1.100.1"\n'
expect_toolchain "1.100.1" "CRLF line endings" '[toolchain]\r\nchannel = "1.100.1"\r\n'
expect_toolchain "1.99.0" "no spaces around equals" '[toolchain]\nchannel="1.99.0"\n'
expect_toolchain reject "floating stable" '[toolchain]\nchannel = "stable"\n'
expect_toolchain reject "floating beta" '[toolchain]\nchannel = "beta"\n'
expect_toolchain reject "nightly with date" '[toolchain]\nchannel = "nightly-2026-11-01"\n'
expect_toolchain reject "minor without patch" '[toolchain]\nchannel = "1.100"\n'
expect_toolchain reject "release with suffix" '[toolchain]\nchannel = "1.100.1-beta.1"\n'
expect_toolchain reject "missing channel" '[toolchain]\ncomponents = ["clippy"]\n'
expect_toolchain reject "two channels" '[toolchain]\nchannel = "1.100.1"\nchannel = "1.99.0"\n'
expect_toolchain reject "shell metacharacters" '[toolchain]\nchannel = "1.100.1; echo x"\n'

status=0
bash "$script_dir/pinned_toolchain.sh" "$work_dir/does-not-exist.toml" >/dev/null 2>&1 || status=$?
[[ "$status" -ne 0 ]] || fail "toolchain: missing file was accepted"

# The repository's own pin must parse.
bash "$script_dir/pinned_toolchain.sh" "$script_dir/../rust-toolchain.toml" >/dev/null ||
  fail "toolchain: rust-toolchain.toml in the repository does not parse"

# Weekly report fixtures: one exception expiring on 2026-12-10.
exceptions="$work_dir/exceptions.md"
printf '%s\n' \
  '| Advisory | Package | Scope | Approval | Expiry |' \
  '| --- | --- | --- | --- | --- |' \
  '| TEST-0001 | `demo` 1.0 | Fixture | Test approval | 2026-12-10 |' >"$exceptions"

# Runs the report builder and returns its output.
report() {
  bash "$script_dir/scheduled_report.sh" "$@"
}

[[ -z "$(report success "$exceptions" 2026-11-01 14)" ]] ||
  fail "report: not silent for a passing run with a distant expiry"
[[ -z "$(report skipped "$exceptions" 2026-11-01 14)" ]] ||
  fail "report: not silent for a skipped gate"

output="$(report success "$exceptions" 2026-12-01 14)"
[[ "$output" == *"TEST-0001 expires on 2026-12-10"* ]] ||
  fail "report: expiry inside the horizon was not listed"

# Boundary: the horizon date itself is not yet "before the horizon".
[[ -z "$(report success "$exceptions" 2026-11-26 14)" ]] ||
  fail "report: expiry on the horizon date was listed one day early"
output="$(report success "$exceptions" 2026-11-27 14)"
[[ "$output" == *"TEST-0001"* ]] || fail "report: expiry one day inside the horizon was not listed"

output="$(report success "$exceptions" 2026-12-20 14)"
[[ "$output" == *"TEST-0001"* ]] || fail "report: already expired exception was not listed"

output="$(report failure "$exceptions" 2026-11-01 14 https://example.invalid/run/7)"
[[ "$output" == *"did not pass"* && "$output" == *"https://example.invalid/run/7"* ]] ||
  fail "report: failed gate was not reported with its run URL"
[[ "$output" != *"TEST-0001"* ]] || fail "report: distant expiry listed in a failure report"

output="$(report cancelled "$exceptions" 2026-11-01 14)"
[[ "$output" == *"did not pass"* ]] || fail "report: cancelled gate was treated as passing"

for bad_args in "success $exceptions 02-12-2026 14" "success $exceptions 2026-12-02 soon"; do
  status=0
  # shellcheck disable=SC2086 # Word splitting builds the argument list on purpose.
  report $bad_args >/dev/null 2>&1 || status=$?
  [[ "$status" -ne 0 ]] || fail "report: malformed arguments accepted: ${bad_args}"
done

if [[ "$failures" -ne 0 ]]; then
  echo "ci scripts tests: ${failures} failure(s)" >&2
  exit 1
fi

echo "ci scripts tests passed"
