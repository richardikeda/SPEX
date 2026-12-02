#!/usr/bin/env bash
set -euo pipefail

# Prints the Rust release pinned in rust-toolchain.toml.
#
# Argument 1 (optional): path to the toolchain file.
#
# Invariant: the channel must be an exact release number (MAJOR.MINOR.PATCH).
# Floating channels such as "stable", "beta" or "nightly" are rejected, because
# the purpose of the pin is that CI never changes compiler without a commit.

toolchain_file="${1:-rust-toolchain.toml}"

if [[ ! -f "$toolchain_file" ]]; then
  echo "pinned toolchain file not found: $toolchain_file" >&2
  exit 1
fi

# Carriage returns are stripped so a CRLF checkout parses identically.
channels="$(tr -d '\r' <"$toolchain_file" | sed -n 's/^channel[[:space:]]*=[[:space:]]*"\(.*\)"[[:space:]]*$/\1/p')"
channel_count="$(printf '%s' "$channels" | grep -c . || true)"

if [[ "$channel_count" -ne 1 ]]; then
  echo "expected exactly one channel entry in $toolchain_file, found $channel_count" >&2
  exit 1
fi

if [[ ! "$channels" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "toolchain channel must be an exact release (MAJOR.MINOR.PATCH), got: $channels" >&2
  exit 1
fi

printf '%s\n' "$channels"
