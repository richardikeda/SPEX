#!/usr/bin/env bash
set -euo pipefail

# Decides whether a pull request must bump VERSION.md (AGENTS.md section 3.1).
#
# Input: the pull request's changed file paths on stdin, one per line.
# Argument 1: the login of the pull request author (may be empty).
#
# Rule: any change to a Rust source file or TOML file outside .github/ requires
# VERSION.md in the same pull request.
#
# Single exemption: a pull request authored by Dependabot whose code-level
# changes are limited to Cargo.toml manifests and the root rust-toolchain.toml
# pin. Dependabot cannot edit VERSION.md, so without this exemption no
# dependency or toolchain update can pass. The exemption is deliberately
# narrow: the author must match exactly and any .rs file or other .toml file
# still requires the bump.

readonly DEPENDABOT_LOGIN='dependabot[bot]'
pr_author="${1:-}"

changed="$(cat)"

# Code-level changes: .rs and .toml files, excluding repository configuration
# under .github/.
code_changed="$(printf '%s\n' "$changed" | grep -E '\.(rs|toml)$' | grep -v '^\.github/' || true)"

if [[ -z "$code_changed" ]]; then
  echo "version-guard: OK (no code-level change)"
  exit 0
fi

if printf '%s\n' "$changed" | grep -qx 'VERSION\.md'; then
  echo "version-guard: OK (VERSION.md was updated)"
  exit 0
fi

# Anything that is not a Cargo.toml manifest or the root toolchain pin keeps
# the bump mandatory, even for Dependabot.
non_manifest_changed="$(printf '%s\n' "$code_changed" | grep -Ev '((^|/)Cargo\.toml|^rust-toolchain\.toml)$' || true)"

if [[ "$pr_author" == "$DEPENDABOT_LOGIN" && -z "$non_manifest_changed" ]]; then
  echo "version-guard: OK (Dependabot dependency-only update; files changed:)"
  printf '%s\n' "$code_changed"
  exit 0
fi

echo "::error file=VERSION.md::VERSION.md must be bumped when code files (.rs / .toml) change."
echo ""
echo "Rule: AGENTS.md section 3.1 - increment last position (1-99); after 99, increment middle and reset."
echo ""
echo "Files that triggered this check:"
printf '%s\n' "$code_changed"
exit 1
