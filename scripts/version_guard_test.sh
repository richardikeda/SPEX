#!/usr/bin/env bash
set -euo pipefail

# Exercises scripts/version_guard.sh with fixed inputs.
# Invariant: the Dependabot exemption never covers Rust sources, non-manifest
# TOML files, or any author other than the exact Dependabot login.

guard="$(dirname "$0")/version_guard.sh"
failures=0

# Runs the guard with an author and a newline-separated file list, then
# compares its exit status with the expected one ("pass" or "fail").
expect() {
  local expected="$1" label="$2" author="$3" files="$4"
  local status=0
  printf '%b' "$files" | bash "$guard" "$author" >/dev/null 2>&1 || status=$?
  local actual="pass"
  if [[ "$status" -ne 0 ]]; then
    actual="fail"
  fi
  if [[ "$actual" != "$expected" ]]; then
    echo "version guard test failed: ${label} (expected ${expected}, got ${actual})" >&2
    failures=$((failures + 1))
  fi
}

# Baseline rule.
expect pass "docs-only change" "someone" 'README.md\ndocs/overview.md\n'
expect pass "empty change list" "someone" ''
expect fail "rust source without bump" "someone" 'spex-core/src/lib.rs\n'
expect pass "rust source with bump" "someone" 'spex-core/src/lib.rs\nVERSION.md\n'
expect fail "manifest without bump, human author" "someone" 'crates/spex-cli/Cargo.toml\nCargo.lock\n'
expect fail "policy toml without bump" "someone" 'deny.toml\n'
expect pass "toml under .github is configuration" "someone" '.github/example.toml\n'
expect pass "lockfile only" "someone" 'Cargo.lock\nfuzz/Cargo.lock\n'

# Dependabot exemption: manifests only.
expect pass "dependabot manifests and lockfile" 'dependabot[bot]' 'spex-core/Cargo.toml\ncrates/spex-mls/Cargo.toml\nCargo.lock\n'
expect pass "dependabot root manifest" 'dependabot[bot]' 'Cargo.toml\nCargo.lock\n'
expect pass "dependabot toolchain pin" 'dependabot[bot]' 'rust-toolchain.toml\n'

# Negative cases: the exemption must not widen.
expect fail "dependabot with rust source" 'dependabot[bot]' 'spex-core/Cargo.toml\nspex-core/src/pow.rs\n'
expect fail "dependabot with policy toml" 'dependabot[bot]' 'spex-core/Cargo.toml\ndeny.toml\n'
expect fail "dependabot with audit exceptions" 'dependabot[bot]' '.cargo/audit.toml\n'
expect fail "manifest look-alike file name" 'dependabot[bot]' 'crates/spex-cli/NotCargo.toml\n'
expect fail "toolchain pin outside the root" 'dependabot[bot]' 'fuzz/rust-toolchain.toml\n'
expect fail "toolchain pin, human author" 'someone' 'rust-toolchain.toml\n'
expect fail "author without bot suffix" 'dependabot' 'spex-core/Cargo.toml\n'
expect fail "author with extra suffix" 'dependabot[bot]x' 'spex-core/Cargo.toml\n'
expect fail "author with different case" 'Dependabot[bot]' 'spex-core/Cargo.toml\n'
expect fail "empty author" '' 'spex-core/Cargo.toml\n'
expect fail "author used as glob" '*' 'spex-core/Cargo.toml\n'

if [[ "$failures" -ne 0 ]]; then
  echo "version guard tests: ${failures} failure(s)" >&2
  exit 1
fi

echo "version guard tests passed"
