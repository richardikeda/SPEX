# MLS Advanced Scenarios Matrix

## Protocol Alignment (Normative)

SPEX means **Secure Permissioned Exchange**.
SPEX is a **protocol**, not just an application.
Security comes before convenience.
Core cryptographic invariants are non-negotiable.
All architecture and behavior described in this document must remain aligned with:
**Secure. Permissioned. Explicit.**

This matrix tracks advanced MLS reliability/security scenarios required for v1 readiness,
with explicit mapping to automated tests in `crates/spex-mls/tests/*`.

## Matrix

| Scenario | Risk / Failure Mode | Primary Test Mapping | Deterministic Negative Coverage |
|---|---|---|---|
| Reorder (`N+1` delayed, `N+2` arrives first) | Group state divergence or accepting commits in invalid order. | `crates/spex-mls/tests/planned_concurrent_updates.rs::receives_n_plus_one_without_n_then_recovers` (recovery path) | `crates/spex-mls/tests/mls_advanced_negative.rs::rejects_reordered_commit_delivery_without_recovery` |
| Replay (same commit delivered twice) | Duplicate state transitions and replay window abuse. | `crates/spex-mls/tests/planned_concurrent_updates.rs::resync_handles_advanced_add_update_remove_permutations` (stale replay rejection via explicit external commit) | `crates/spex-mls/tests/mls_advanced_negative.rs::rejects_replayed_commit_deterministically` |
| Replay after resync (commit at current epoch delivered again) | Accepting stale commit after successful gap recovery. | `crates/spex-mls/tests/planned_concurrent_updates.rs::rejects_stale_replay_after_successful_resync` | Out-of-order metadata asserted explicitly (`expected_epoch` and `received_epoch`). |
| Out-of-order epoch (stale/current epoch received) | Accepting invalid epochs that violate monotonic progression. | `crates/spex-mls/tests/planned_concurrent_updates.rs::concurrent_add_and_remove_same_interval_is_rejected` | `crates/spex-mls/tests/mls_advanced_negative.rs::rejects_stale_epoch_commit_out_of_order` |
| Partial recovery (subset of missing commits) | Unsafe recovery with epoch gaps or incomplete state reconstruction. | `crates/spex-mls/tests/planned_concurrent_updates.rs::rejects_partial_resync_recovery_with_missing_epochs` | `crates/spex-mls/tests/mls_advanced_negative.rs::rejects_partial_recovery_for_missing_epoch_chain` |
| Rejected commit (unsupported `cfg_hash_id` alongside other changes) | Half-applied commit: protocol suite or flags changed while epoch, secret, and extensions stay at the old state. | `crates/spex-mls/tests/commit_atomicity.rs::successful_commit_applies_all_fields` | `crates/spex-mls/tests/commit_atomicity.rs::rejected_hash_id_does_not_apply_any_field` (whole-group equality after the error) |
| Failed recovery (a missing or target commit is rejected mid-sequence) | Group left at an intermediate epoch while the caller sees an error. | `crates/spex-mls/tests/commit_atomicity.rs::successful_recovery_matches_sequential_application` | `crates/spex-mls/tests/commit_atomicity.rs::recovery_failure_in_missing_commit_leaves_group_unchanged` and `recovery_failure_in_target_commit_leaves_group_unchanged` |

## Notes

- All negative tests above are deterministic and assert both explicit error behavior and epoch invariants (no unintended state advance).
- `Group::apply_commit` is atomic: every check that can fail runs before any field changes, so a rejected commit leaves the group unchanged. `Group::apply_commit_with_recovery` is all-or-nothing: if any commit in the sequence fails, the group keeps the state it had before the call, including its epoch.
- Error metadata checks are mandatory in advanced negatives (`expected_epoch`, `received_epoch`) to keep failures explicit and auditable.
- This matrix is referenced by the v1 readiness section in `README.md`.
