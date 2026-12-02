# Changelog

All notable changes to this project are documented in this file.

This project follows **Semantic Versioning**:  
https://semver.org/

---

## [Unreleased]

### Scope
- Post-v1 maintenance and v2 planning.

### Security

- `spex-mls` now accepts only allowlisted MLS cipher suites
  (`ALLOWED_CIPHERSUITE_IDS`). The single entry is `0x0001`
  (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`). Group creation, commits
  that change the suite, and MLS client construction reject any other
  identifier with an explicit `UnsupportedCipherSuite` error. Before this,
  the MLS client accepted every suite the crypto provider implemented and
  the SPEX group layer accepted any identifier. `MlsError` gains the
  `UnsupportedCipherSuite` variant. The wire encoding is unchanged.
- Migrated `chacha20poly1305` 0.10 to 0.11 at the six AEAD call sites.
  Known-answer tests for group messages, envelope payloads and the encrypted
  state file show the ciphertext bytes are identical. A state-file nonce of
  the wrong length now returns an explicit error instead of reaching a
  panicking constructor.
- `Group::apply_commit` is now atomic. A commit that changed the protocol
  suite or flags and also carried an unsupported `cfg_hash_id` was rejected
  with `UnsupportedHashId` after the protocol suite and flags had already been
  written, leaving the group with a context that matched neither its
  extensions nor its epoch. All checks now run before any field changes. The
  successful path is unchanged.
- `Group::apply_commit_with_recovery` is now all-or-nothing. When a missing
  commit or the target failed part-way through, the commits before it stayed
  applied and the group was left at an intermediate epoch. The sequence is now
  applied to a working copy that replaces the group only if every commit
  succeeds; on error the group keeps the state it had before the call.

- Upgraded `mls-rs` 0.56 to 0.58 and `mls-rs-crypto-rustcrypto` 0.22 to 0.24.
  This resolves RUSTSEC-2026-0387 (`crypto-bigint`) and removes the last
  consumer of `curve25519-dalek` 4.1.3 (RUSTSEC-2026-0620). `cargo audit`
  reports no vulnerability on either lockfile and both advisory exceptions
  recorded for 1.0.33 are removed. The 1.0.33 entry said no newer upstream
  release existed; that was wrong, and the exceptions record carries the
  correction.

### CI and maintenance

- Dependency versions and package metadata are declared once in the root
  `Cargo.toml` (`[workspace.dependencies]`, `[workspace.package]`) and
  inherited by the six crates. `rust-version` is declared as 1.95. The
  resolved dependency graph and both lockfiles are unchanged.
- Removed the tracked build and test output captures from the repository root
  and ignored them.
- Compiled `argon2` and `blake2` with optimizations in development and test
  builds. The PoW tests ran about ten times slower unoptimized and set the
  length of the CI test run; the sum of test run times fell from 166.6 to 69.7
  seconds locally. Release builds and Argon2id output are unchanged.
- CodeQL no longer analyzes the `fuzz/` workspace, which made the extractor
  load every dependency twice, and its job now installs the pinned toolchain
  and caches the crate registry.
- Reduced the per-pull-request CI. The Ubuntu beta row is removed. The
  all-features test run covers `spex-core` only, the one crate whose compiled
  code changes with a feature, instead of repeating the whole workspace on
  identical code. The critical-crate job moved to the weekly and manual runs.
  The full default-feature suite, Clippy and rustdoc with all features, and
  the macOS and Windows builds still run on every pull request.
- Pinned the Rust release in `rust-toolchain.toml` (1.100.1). Every workflow
  installs that exact release instead of floating `stable`, so a new compiler
  or Clippy lint can no longer break `main` without a commit. The beta row
  stays as an early warning, and Dependabot proposes toolchain updates.
- The weekly CI run now opens or updates a tracking issue when it fails or
  when an advisory exception expires within 14 days.
- Documented exception windows: 30 days for vulnerability advisories, 90 days
  for unmaintained-crate notices. The `paste` and `zvariant` notices moved to
  2027-03-02.
- The release documentation gate now requires `CI Gate` in the recorded branch
  protection and rejects a floating `toolchain: stable` in workflows.
- Shell scripts and the toolchain pin are always checked out with LF.
- The Version Guard no longer blocks Dependabot: a pull request authored by
  `dependabot[bot]` that changes only `Cargo.toml` manifests is exempt from
  the `VERSION.md` bump. Every other pull request, and any Dependabot pull
  request touching `.rs` or non-manifest `.toml` files, is checked as before.
  The rule moved to `scripts/version_guard.sh` with a test script that runs
  in the guard job and in the negative gate.
- Dependabot now groups only patch releases of non-cryptographic crates.
  Minor and major updates, and every update to a cryptographic or protocol
  crate, are opened as individual pull requests so one breaking bump cannot
  stall the others.
- Changes under `scripts/` now trigger the full CI gates instead of being
  treated as documentation-only.
- Recorded in `AGENTS.md` and `CONTRIBUTING.md` that agents commit under
  their own identity, never sign off for anyone, and that agent pull requests
  are squash-merged by the maintainer.

### Security

- Refreshed the root and fuzz lockfiles and upgraded `libp2p` 0.56 to 0.57,
  `rusqlite` 0.39 to 0.43, and `ed25519-dalek` 2.2 to 3.0. This removes the
  active-path advisories in `libp2p-gossipsub` (RUSTSEC-2026-0534,
  RUSTSEC-2026-0536) and bundled SQLite (RUSTSEC-2026-0459), moves SPEX's own
  signature path to patched `curve25519-dalek` 5.1.0, and clears the
  `hickory-proto`, `quinn-proto`, `rustls`, `tokio`, `snow`, and `url` findings.
  `cargo audit` on the root lockfile went from 42 advisory matches to two
  vulnerabilities plus four unmaintained warnings.
- Upgraded `mls-rs` 0.55 to 0.56, `argon2` 0.5 to 0.6, `reqwest` 0.12 to 0.13,
  `base64` 0.22 to 0.23, `parking_lot` 0.12 to 0.13, and `dirs` 6 to 7 with no
  production source change for the upgrades themselves. `chacha20poly1305` stays on 0.10 because 0.11
  deprecates the key and nonce constructors used at six AEAD call sites.
- Added known-answer tests that pin Ed25519 (RFC 8032) and Argon2id PoW output
  bytes and that load an encrypted state file written before the upgrade, so
  a dependency update cannot silently change signatures, PoW, or at-rest
  compatibility.
- Removed the expired Hickory, Yamux, and `tls_codec` advisory exceptions,
  which no longer apply, and recorded time-bounded exceptions through
  2027-01-01 for RUSTSEC-2026-0387 (`crypto-bigint`) and RUSTSEC-2026-0620
  (`curve25519-dalek` 4.1.3), both reachable only through
  `mls-rs-crypto-rustcrypto` 0.22.1.
- Returned `yanked` to `deny` in `deny.toml` and made `.cargo/audit.toml` the
  only `cargo audit` exception list; the supply-chain workflow no longer
  passes inline `--ignore` flags.
- Replaced an unreachable error mapping on the infallible libp2p
  `with_behaviour` step with an exhaustive empty match. Rust 1.100 rejects the
  old form under `-D warnings`, which was failing the quality gate on `main`.
  Runtime behavior is unchanged.
- Updated the pinned GitHub Actions SHAs for `codeql-action`, `rust-cache`,
  `install-action`, `upload-artifact` (v4 to v7), and `action-gh-release`.
- Patched active `h2` and `event-listener` supply-chain findings in the root
  and fuzz lockfiles, revalidated every retained advisory exception, renewed
  them through 2026-09-22 with explicit maintainer approval, and made the
  release documentation gate fail closed on expired exception dates.
- Pinned every remote GitHub Action to a reviewed full commit SHA, reduced the
  release workflow token to read-only by default, and added release-gate
  enforcement for immutable action references and job-scoped release writes.
- Regenerated and independently audited the fuzz lockfile, resolving its stale
  vulnerable `quinn-proto` graph, and documented time-bounded controls for
  upstream-retained Hickory, Yamux, `tls_codec`, and `paste` findings.
- Replaced the state-encryption salt's zero-filled temporary buffer with explicit
  OS-backed entropy generation. Each Argon2id-protected state save receives a
  distinct persisted salt, and regression coverage verifies the property.
- Added an explicit receiver-owned request PoW policy, bound PoW inputs to the
  request subject, target, role, and timestamp, enforced freshness, and persisted
  accepted-request identifiers to reject replay.
- Changed the P2P listener default from all interfaces to loopback. External P2P
  exposure now requires an explicit `--listen-addr` value.

### Build performance

- Recorded clean, warm, incremental, test-compilation, disk, and CI baselines
  for the Rust workspace with a reproducible developer workflow.
- Removed the unused Native TLS/OpenSSL path from CLI tests, kept Criterion out
  of ordinary bridge tests behind an explicit benchmark feature, and removed a
  redundant workspace build from the stable CI test row.
- Added the pinned Nextest runner with preserved doctests and JUnit timing
  artifacts; the local default suite fell from 182.80 seconds with Cargo's
  executor to 69.01 seconds with identical 214-test coverage.
- Reduced development debug information to line tables, preserving source
  locations while preventing multi-gigabyte PDB and incremental-artifact
  growth from exhausting the Windows build disk.
- Removed unused Axum, Criterion, and MLS parallel features, made `OsRng`
  activation explicit, and reduced one cold MLS resynchronization callback
  from 956 to 46 LLVM lines through a measured thin generic wrapper.

---

## [1.0.24] - 2026-07-16

### CI and dependency compatibility

- Updated the supported `rand`/`rand_core` APIs used by nonce and key material
  generation; the cryptographic OS entropy source and protocol behavior are
  unchanged.
- Updated the keyring dependency and disabled unused libp2p DNS/mDNS defaults.
- Documented time-bounded, feature-guarded exceptions for the two advisories
  retained only as optional libp2p packages in `Cargo.lock`.
- Added regression coverage for configured PoW nonce generation length.

---

## [1.0.23] - 2026-04-14

### First Public Release (Stable)

This is the first public GitHub Release aligned with the repository version
metadata in `VERSION.md`.

- Public release/tag baseline is now `v1.0.23`.
- Existing local tags up to `v1.0.4` are historical milestones.
- Improvements documented in `1.0.5` through `1.0.20` are included in the
  stable public baseline represented by `v1.0.23`.
- From this point forward, release tag and `VERSION.md` must remain synchronized.

### Consolidated Improvements Included Since v1.0.4

- CI hardening and performance:
  - docs-only skip strategy;
  - reusable CI umbrella orchestration;
  - workflow reliability, permission hardening, and status-check coherence;
  - CodeQL runtime/performance and maintainability improvements.
- Security and governance posture:
  - vulnerability reporting migration to GitHub Security Advisories;
  - branch protection and release gate policy alignment;
  - repository hygiene and auditability refinements.
- Documentation and open-source readiness:
  - public docs entry-point and archive reorganization;
  - release process clarity and policy consistency updates.

---

## [1.0.20] - 2026-04-13

### CI: Workflow Audit and Cleanup

Expanded the docs-only CI skip work with full workflow coherence fixes.

**Removed `auto-version.yml`:**
- The workflow was broken by design: `peter-evans/create-pull-request@v8` creates
  commits using `GITHUB_TOKEN`, which are unsigned. The branch ruleset requires
  signed commits, so every auto-version PR was unmerge-able.
- Additionally, the workflow would fire on docs-only pushes (since `ci-gate`
  always passes), triggering spurious version bumps for non-code changes.
- `version-guard` already enforces the AGENTS.md §3.1 bump rule at PR time;
  a post-merge auto-bump is redundant. Version increments remain a manual step.

**Updated `ci-umbrella.yml`:**
- `version-guard` is now gated on `needs.detect-changes.outputs.src_changed == 'true'`
  in addition to `github.event_name == 'pull_request'`.
  Docs-only PRs skip the full-history checkout entirely.

**Simplified `codeql.yml`:**
- Removed the single-item `strategy.matrix` (`language: [rust]`, `build-mode: [none]`).
  SPEX has one language; the matrix added no value and produced a confusing
  job name (`Analyze (rust)` via a template expression). Now uses literal values.

---

## [1.0.19] - 2026-04-13

### CI: Docs-Only Skip

- Added `detect-changes` job to `ci-umbrella.yml` that detects whether a PR or
  push contains source-level changes (`.rs` / `.toml` files, excluding
  `Cargo.lock` and `.github/` paths).
- `rust`, `release-readiness`, and `codeql` jobs are now conditional on
  `src_changed == 'true'`, so they are skipped automatically for documentation-
  only changes.
- `version-guard` continues to run on all PRs regardless of change type
  (it already passes gracefully when no code changed).
- Added `ci-gate` aggregator job (runs unconditionally via `always()`) as the
  single required status check in the branch ruleset; passes when all jobs
  succeeded or were legitimately skipped.
- Scheduled (`cron`) and `workflow_dispatch` runs always execute all jobs
  regardless of file paths.

---

## [1.0.18] - 2026-04-13

### Documentation Public Hygiene and Security Disclosure

- Updated vulnerability reporting guidance to use GitHub Security Advisories
  instead of a public mailto contact.
- Synchronized `TODO.md` release header and release-tag guidance with the current
  repository version lineage.
- Added a documentation entry-point (`docs/index.md`) with persona-based
  navigation for public onboarding.
- Reorganized historical release records into `docs/archive/` and converted old
  top-level files into explicit archive pointers to reduce onboarding noise while
  preserving transparency.
- Clarified roadmap contribution language to point protocol governance through
  `CONTRIBUTING.md` and ADR workflow under `docs/decisions/`.

---
## [1.0.17] - 2026-04-13

### Repository Hygiene and Audit

- Added `local.md` to `.gitignore` to prevent git-history backup files from
  being accidentally committed.
- Verified all `release_gate_docs.sh` checks pass on current HEAD.
- Security audit of full commit history: no credentials, tokens, or secrets
  found committed at any point in history.
- Documented missing CHANGELOG entries for 1.0.15 and 1.0.16.

---

## [1.0.16] - 2026-04-13

### Bridge, Cleanup, and Branch Protection

- Added `ClientAddr` extractor for optional client socket address in Axum
  handlers (`spex-bridge`).
- Removed orphan gitlink entry `.claude/worktrees/gallant-noyce` that was
  causing `fatal: No url found for submodule path` warnings in CI post-job
  cleanup.
- Updated `.gitignore` to exclude `.claude/` and transient local files.
- Updated `branch-protection/main.json` to document the required CI status
  checks: `CI Umbrella`, `Release Readiness / Critical release tests (core,
  mls, transport)`, and `Version Guard / version-bump-required`.

---

## [1.0.15] - 2026-04-12

### CI Umbrella and Workflow Unification

- Implemented `ci-umbrella.yml` as the single orchestration entry-point:
  all gates (`rust.yml`, `release-readiness.yml`, `codeql.yml`,
  `version-guard.yml`) are now called as reusable `workflow_call` units and
  produce a single top-level status check (`CI Umbrella`).
- Unified CI workflows and enhanced auto-versioning with a loop-guard to
  prevent runaway version increment loops.
- Added `permissions` blocks to all workflows for least-privilege operation.
- Improved `Rust CI` concurrency: in-progress runs on the same ref are
  cancelled to reduce queue pressure while keeping scheduled/manual runs
  intact.
- Optimized CodeQL workflow: switched from `autobuild` to `build-mode: none`
  (moved to CHANGELOG 1.0.13 context, finalized here); reduced CodeQL job
  timeout to 30 min.

---

## [1.0.14] - 2026-04-11

### CI Workflow Reliability and Performance

- Removed duplicate lint/doc stage from `.github/workflows/rust.yml`; those checks remain enforced in `.github/workflows/release-readiness.yml`, reducing redundant CI time.
- Fixed `release-readiness` concurrency behavior to match the documented intent: scheduled and manual runs are no longer canceled mid-execution.

---

## [1.0.13] - 2026-04-11

### CI Fixes — CodeQL Performance and Cross-Platform Compatibility

- Switched CodeQL from `autobuild` to `build-mode: none` (source-level analysis).
  Eliminates full Rust compilation during analysis — cuts CodeQL time from ~90 min
  to ~30 min and removes need for Rust toolchain/cache in the CodeQL job.
- Fixed Windows build failure in Rust CI: added `shell: bash` to cargo fetch retry
  loops (bash syntax was incompatible with the Windows default PowerShell shell).
- Updated `release_gate_docs.sh` to match the current release-readiness workflow
  format (individual per-crate test assertions instead of single combined command).
- Reduced CodeQL timeout from 90 min to 30 min.

---

## [1.0.12] - 2026-04-11

### CI Umbrella — Full Unification and Auto-Version

- Fixed umbrella permissions: added `security-events: write` and `actions: read`
  so CodeQL can upload SARIF results (was silently failing with `contents: read` only).
- Fixed concurrency groups in all reusable workflows: replaced `github.workflow`
  (which resolved to the caller's name) with static prefixes per workflow.
- Converted `version-guard.yml` to `workflow_call` and integrated into the umbrella
  (runs only on `pull_request` events).
- Made `auto-version.yml` trigger automatically via `workflow_run` after CI Umbrella
  succeeds on `main` push. Includes loop-guard to skip if last commit is already
  an auto-version bump.
- Updated `peter-evans/create-pull-request` from v6 to v8.
- Updated README.md badge to single umbrella CI status.
- Updated README.md governance references to point to `ci-umbrella.yml`.

---

## [1.0.11] - 2026-04-11

### CI Umbrella — Centralized Workflow Orchestration

- Added centralized CI orchestration workflow:
  - `.github/workflows/ci-umbrella.yml` now serves as the single entrypoint for PR/push/manual/schedule CI execution.
- Converted primary CI workflows to reusable `workflow_call` units:
  - `.github/workflows/rust.yml`
  - `.github/workflows/release-readiness.yml`
  - `.github/workflows/codeql.yml`
- Added controlled extended-check execution via umbrella input:
  - `run_extended_checks` triggers robustness and supply-chain jobs when needed.
- Improved resilience for transient network failures by adding retry loops around
  `cargo fetch --locked` in reusable workflows.

---

## [1.0.10] - 2026-04-11

### CI Professionalization — Workflow Modernization and Hardening

- Updated all workflow checkout steps to `actions/checkout@v6` to remove deprecated
  Node 20 runtime usage warnings and align with current GitHub Actions runner expectations.
- Upgraded CodeQL actions to `github/codeql-action@v4` (`init`, `autobuild`, `analyze`) to
  keep static security analysis on the current supported major.
- Added explicit workflow/job hardening controls:
  - least-privilege `permissions: contents: read` in readiness and CI flows where write access
    is not required;
  - `timeout-minutes` on long-running jobs to avoid hanging runners and uncontrolled CI spend.
- Improved CI determinism and consistency in Rust CI:
  - standardized Linux runner to `ubuntu-24.04` in build matrix;
  - defined shared environment variables (`CARGO_TERM_COLOR`, `RUST_BACKTRACE`) at workflow scope.

---

## [1.0.9] - 2026-04-08

### Open Source Structure — Repository Completeness Pass

**New files — Recommended (now active):**
- `.github/workflows/codeql.yml`: CodeQL static security analysis with
  `security-extended` query suite; runs on push/PR to `main` and weekly schedule.
- `.github/dependabot.yml`: automated dependency updates for Cargo and
  GitHub Actions; weekly PRs grouped to reduce noise.

**New files — Optional (deliberate inclusion):**
- `.github/workflows/release.yml`: skeleton workflow for publishing crates to
  crates.io on tag push. Guarded with `if: false` — not active until the publish
  audit checklist is complete. Activation requires `CARGO_REGISTRY_TOKEN` secret.
- `.github/ISSUE_TEMPLATE/question.yml`: structured question form in native
  GitHub YAML format; prevents blank security questions and routes reporters.
- `.github/FUNDING.yml`: placeholder for future GitHub Sponsors profile.
- `ROADMAP.md`: documents v1.0 baseline, v1.x maintenance items, v2 planned
  work, and out-of-scope protocol invariants.
- `NOTICE`: MPL-2.0 copyright notice, license summary, and SBOM generation hint.

**New directory — ADR index:**
- `docs/decisions/README.md`: Architecture Decision Records index, format guide,
  and blank template.
- `docs/decisions/0001-license-mpl-2.md`: First ADR documenting the MPL-2.0
  license selection rationale, AGPLv3 comparison, and future dual-licensing path.

---

## [1.0.8] - 2026-04-08

### CI Automation — Version Guard and Auto Version Bump

- Added `version-guard.yml` workflow: required PR check that fails when `.rs` or
  `Cargo.toml` files change without a corresponding `VERSION.md` bump, enforcing
  the AGENTS.md §3.1 versioning rule on every pull request to `main`.
- Added `auto-version.yml` workflow: `workflow_dispatch` trigger that reads the
  current version, applies the AGENTS.md bump rule (patch 1–99, then minor wrap),
  updates both `VERSION.md` and `CHANGELOG.md`, and opens a PR — no direct push
  to `main`, compatible with branch protection.
- Fixed `cargo fmt` formatting drift across `spex-core/src/cbor.rs`,
  `crates/spex-client/src/lib.rs`, and `crates/spex-bridge/tests/integration.rs`.
  This was the root cause of the failing `lint` CI job.
- Added CI status badges (`Rust CI`, `Release Readiness`) to `README.md`.
- Updated `branch-protection/main.json` to document `version-bump-required` as a
  required status check alongside `release-critical-tests`.

---

## [1.0.7] - 2026-04-08

### Licensing Compliance and Versioning Policy

- Added `// SPDX-License-Identifier: MPL-2.0` to Rust source files under `spex-core/`, `crates/`,
  and `fuzz/` for per-file license traceability.
- Documented repository versioning policy in `README.md` and `CONTRIBUTING.md`:
  `Cargo.toml` as crate publish source of truth, `VERSION.md` as protocol/repo release metadata,
  and `CHANGELOG.md` as human-readable release history.
- Corrected `CONTRIBUTING.md` pull request process formatting for clearer DCO sign-off guidance.
- Reviewed crate version harmonization and kept it pending explicit publish audit to avoid unsafe
  SemVer signaling.

---

## [1.0.6] - 2026-04-08

### Open Source Readiness — Governance and Metadata

- Reinforced repository licensing clarity in `README.md` and `CONTRIBUTING.md` by
  documenting SPEX as a single-license MPL-2.0 project with no current AGPL or dual-license path.
- Added DCO sign-off requirement to `CONTRIBUTING.md` for contributor provenance and
  clearer inbound rights handling.
- Expanded `SECURITY.md` with public/private contact guidance and explicit release-note
  tracking expectations for security updates.
- Hardened `.gitignore` with IDE, environment, and operating-system junk file patterns.
- Added publication metadata to workspace crates (`description`, `repository`, `homepage`,
  `readme`, `keywords`, `categories`) and aligned `fuzz/Cargo.toml` with MPL-2.0 metadata.

---

## [1.0.5] - 2026-04-08

### CI Optimization — Build Time Reduction

- **Removed sccache** from `rust.yml`: sccache had 0% cache hit rate across all runners
  (0 hits / 330–393 misses). Eliminated `RUSTC_WRAPPER`, `SCCACHE_GHA_ENABLED`,
  `SCCACHE_DIR` env vars, and `mozilla-actions/sccache-action` step.
  `Swatinem/rust-cache` alone provides incremental build caching via `target/` and
  `~/.cargo/registry` directories.
- **Added `paths-ignore`** to `rust.yml` for `push` and `pull_request` triggers:
  `**/*.md`, `**/*.MD`, `docs/**`, `LICENSE.MD`, `.github/branch-protection/**`,
  `scripts/release_gate_docs.sh`. Documentation-only commits no longer trigger the
  3-job build matrix (~6–10 min savings per docs-only push).
- **Added `Swatinem/rust-cache`** to `release-readiness.yml` jobs (`release-critical-tests`,
  `release-docs-and-quality`, `release-robustness`) that previously had no caching at all.
  Added `cargo fetch --locked` warmup step to all cached jobs.
- **Simplified `Swatinem/rust-cache` config** in `rust.yml`: removed `add-job-id-key: false`
  and `cache-directories` (sccache dir no longer needed).
- `release-readiness.yml` intentionally kept **without `paths-ignore`** because
  `release_gate_docs.sh` validates documentation presence and structure.
- TODO.md reorganized with `[TASK N]` labels and only pending items.

---

## [1.0.4] - 2026-04-07

### Security — RUSTSEC-2021-0127 Resolved

- **Migrated serde_cbor → ciborium**: The unmaintained `serde_cbor` crate (RUSTSEC-2021-0127)
  has been fully replaced with `ciborium 0.2` across the entire workspace.
- Removed `serde_cbor` from `spex-core`, `spex-client`, `spex-bridge` (dev), `spex-transport` (dev),
  and `fuzz` crate Cargo.toml files.
- Removed the `RUSTSEC-2021-0127` advisory exception from `deny.toml`. `cargo deny check` now
  passes with no advisory exceptions.
- `spex-core/src/cbor.rs` — CTAP2 canonical encoder/decoder ported to `ciborium::Value`. Public API
  is unchanged; all CTAP2 test vectors pass.
- `spex-core/src/types.rs` and `spex-core/src/log.rs` — all `to_cbor_value()` implementations
  updated to use `ciborium::Value` (including `BTreeMap<u64, Value>` extension fields).
- Removed the `half` crate dependency from `spex-core`; f16 encoding is now implemented inline.
- All test files (`ctap2_cbor_vectors.rs`, `full_flow_integration.rs`, `two_identity_flow.rs`)
  updated to use `ciborium::Value` and `ciborium::de::from_reader`.

### Release Traceability

- Created local git version tags: `v1.0.0`, `v1.0.1`, `v1.0.2`, `v1.0.3`, `v1.0.4`.
  Push with: `git push origin v1.0.0 v1.0.1 v1.0.2 v1.0.3 v1.0.4`

### TLS Deployment Automation

- Added `scripts/tls_validation.sh`: automates the 5-check TLS deployment validation
  (certificate validity, protocol enforcement, HTTP redirect, chain trust, plain-HTTP rejection).
  Produces an `tls-validation-evidence.txt` file for attachment to release notes.
  Usage: `./scripts/tls_validation.sh <bridge-host>`

### Version

- `VERSION.md` incremented to `1.0.4`.

---

## [1.0.3] - 2026-04-07

### License Alignment
- Aligned all crate `Cargo.toml` files to `MPL-2.0`, resolving the inconsistency between the
  `LICENSE.MD` / `README.md` (MPL-2.0) and the previous `Apache-2.0 OR MIT` manifest fields.
- `cargo deny check` passes with the corrected license declarations.

### Version Coherence
- Added `CHANGELOG.md` entry for the previously undocumented `1.0.2` version.
- Incremented `VERSION.md` from `1.0.2` to `1.0.3` per AGENTS.md versioning rules.
- Documented the git tag creation requirement in the release runbook: maintainers must
  create and push version tags (`git tag v1.0.0`, `v1.0.1`, `v1.0.2`, `v1.0.3`) after this
  release is merged to establish full provenance traceability.

### Security Exception Formalization
- Replaced the informal `deny.toml` comment for `RUSTSEC-2021-0127` (`serde_cbor`) with a
  structured risk-acceptance record: expiration date, owner, mitigation strategy, and removal plan.
- Documented the migration path to `ciborium` as the tracked follow-up item.

### TLS Production Model
- Defined the mandatory reverse-proxy TLS deployment model for the bridge server.
- Added `docs/bridge-tls-deployment.md` with step-by-step TLS configuration guidance,
  validation checklist, and reverse-proxy examples.
- Updated the previously `#[ignore]` TLS validation checklist in `spex-bridge/tests/integration.rs`
  to an executable test that verifies the bridge can serve requests over a TLS-terminated path.
- Updated `docs/security.md` with concrete TLS production deployment requirements.

---

## [1.0.2] - 2026-04-07

### Documentation
- Refactored core governance and protocol documentation for clarity and consistency.
- Standardized English across all docs; removed stale or duplicate content.
- No functional code changes in this version.

### Notes
- `VERSION.md` was incremented to `1.0.2` during documentation cleanup.
- No git tag was created at the time; see git tag creation requirement in `1.0.3` entry above.

---

## [1.0.1] - 2026-04-07

### Documentation and Governance
- Migrated Portuguese documentation to English across core repository docs.
- Added institutional metadata to public docs: project creation year (2026), author (Richard Ikeda), and open-source positioning.
- Clarified that SPEX was initially personal-use and is published open source for adoption and code verification.

### Open Source Readiness
- Standardized governance and security messaging for public contributors and reviewers.
- Consolidated references to release checklist, runbook, branch protection policy, and CI gates.
- Added a single PT-BR guide for users covering project purpose, architecture rationale, usage, and API integration paths.

### TODO and Backlog Hygiene
- Removed completed historical items from TODO and kept only active pending work.
- Moved completed task history into changelog-level concise records.

---

## [1.0.0] - 2026-04-07

### Release Summary
- First stable SPEX protocol release with v1 closure gates satisfied.
- Release checklist and operational runbook finalized for reproducible go/no-go decisions.

### Security / Supply Chain
- Resolved cargo-deny blockers across advisories, bans, licenses, and source policy.
- Upgraded vulnerable transitive dependencies in lockfiles.
- Added explicit temporary exception for `RUSTSEC-2021-0127` (`serde_cbor`) with documented mitigation policy.
- Removed wildcard internal dependency declarations by pinning local crate versions.

### Testing and Quality
- Full workspace regression revalidated (`cargo test --workspace --locked -q`).
- Formatting gate validated (`cargo fmt --all -- --check`).
- Supply-chain gate validated (`cargo deny check`).
- Stabilized CLI negative-path assertion for invalid PoW to enforce explicit 4xx rejection semantics.

### Documentation
- Synchronized release status in `TODO.md` and `TESTS.md` with actual validated gate state.
- Added formal go/no-go decision record for v1.0.0.
- Added resolution report for all pending blockers plus v2 direction.

---

## Published Versions

- `1.0.23` (current public release)
- `1.0.3` (local tag: v1.0.3)
- `1.0.2` (local tag: v1.0.2, same commit as v1.0.1 — documentation-only)
- `1.0.1` (local tag: v1.0.1)
- `1.0.0` (local tag: v1.0.0)
- `0.1.65` ... `0.1.0`

**Git tag status**: Local tags `v1.0.0`–`v1.0.4` exist; this release adds `v1.0.23`.
Push with:
`git push origin v1.0.0 v1.0.1 v1.0.2 v1.0.3 v1.0.4 v1.0.23`

This list is aligned with `VERSION.md`.

---

## [0.1.51 - 0.1.65] - Security Hardening and Test Expansion

### Security / Behavior Summary
- Hardened handling of secrets and runtime configuration to reduce accidental credential exposure.
- Tightened validation and failure-path behavior in bridge/client flows.
- Increased deterministic validation coverage (PoW/signature/hash paths) and regression protection.

### Notable Workstreams
- Security fixes around sensitive value handling and safer defaults.
- Expanded protocol and bridge tests, including negative/failure-oriented scenarios.
- CI and formatting stabilization to reduce drift between local and automated checks.

### Commit / Tag Cross-References
- Representative commits: `de23072`, `2e02633`, `654fc38`, `61c86f0`, `5f02c1f`, `a8cb92f`.
- Tag references: no version tags found in repository (`git tag --list` returned empty).

---

## [0.1.21 - 0.1.50] - Bridge Reliability, Performance, and Validation Improvements

### Security / Behavior Summary
- Improved explicit validation boundaries in bridge ingestion and message publication flows.
- Strengthened reliability under chunked/inbox transport scenarios.
- Reduced non-deterministic behavior risks via cleanup and helper deduplication.

### Notable Workstreams
- Bridge inbox write/ingest integration enhancements.
- Performance optimizations in validation/reassembly hot paths.
- Additional interoperability and integration scenarios.

### Commit / Tag Cross-References
- Representative commits: `a1f7534`, `81468ad`, `8ccb27b`, `2a0a7de`, `1838769`.
- Tag references: no version tags found in repository (`git tag --list` returned empty).

---

## [0.1.1 - 0.1.20] - Post-Release Stabilization of Initial SPEX Protocol

### Security / Behavior Summary
- Consolidated baseline protocol invariants after initial release (permissions, signatures, canonical encoding).
- Improved error handling and developer/operator visibility without weakening validation.
- Progressive test hardening for protocol edge cases and compatibility vectors.

### Notable Workstreams
- Early bug fixes and compatibility corrections.
- Validation and wire-format conformance adjustments.
- Initial expansion of automated checks and test vectors.

### Commit / Tag Cross-References
- Historical patches in this range are aggregated due limited per-patch metadata in this changelog.
- Use repository commit history for detailed forensic traceability (`git log --oneline`).

---

## [0.1.0] - Initial Public Release

### Added
- Core SPEX protocol implementation.
- Ed25519 identity and signature verification.
- Grant tokens with expiration and capability flags.
- PoW validation with minimum security parameters.
- Canonical CBOR serialization (CTAP2).
- MLS integration for encrypted threads.
- HTTP bridge API with explicit validation.
- Chunked transport and inbox scanning.
- CLI tooling for identity, cards, grants, and messaging.
- Initial documentation set.

### Security
- End-to-end encryption enforced.
- Context binding via `cfg_hash` and `epoch`.
- Transport treated as untrusted by design.
- Key changes treated as critical events.

---

## Versioning Notes

- Patch releases (`x.y.z`) include bug fixes and security patches.
- Minor releases (`x.y`) may add features without breaking compatibility.
- Major releases (`x`) may introduce breaking protocol changes.

Breaking changes are always documented explicitly.

---

**Secure.  
Permissioned.  
Explicit.**
