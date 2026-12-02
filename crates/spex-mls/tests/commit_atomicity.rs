// SPDX-License-Identifier: MPL-2.0
//! Atomicity tests for `Group::apply_commit` and `Group::apply_commit_with_recovery`.
//!
//! A rejected commit, or a rejected recovery sequence, must leave the group
//! exactly as it was before the call: no field of the context, the epoch, the
//! members, or the group secret may change when an error is returned.

use spex_core::types::ProtoSuite;
use spex_mls::{mls_extensions, Commit, Group, GroupConfig, MlsError};

/// Hash identifier that `spex-mls` does not support and must reject.
const UNSUPPORTED_HASH_ID: u16 = 0xFFFF;

/// Builds the deterministic protocol suite used to create test groups.
fn base_proto_suite() -> ProtoSuite {
    ProtoSuite {
        major: 0,
        minor: 1,
        ciphersuite_id: 1,
    }
}

/// Builds a deterministic group at epoch 1 with one member and flags 0.
fn seeded_group() -> Group {
    let mut group = Group::create(GroupConfig::new(base_proto_suite(), 0, 1, vec![0x42; 32]))
        .expect("group creation must succeed");
    group
        .add_member("alice")
        .expect("seed member commit must succeed");
    group
}

/// Asserts that `group` equals `before` field by field and as a whole.
///
/// The explicit field checks give a readable failure message; the whole-struct
/// comparison also covers members and the internal hash identifier.
fn assert_group_unchanged(group: &Group, before: &Group) {
    assert_eq!(group.context(), before.context(), "context must not change");
    assert_eq!(group.epoch(), before.epoch(), "epoch must not change");
    assert_eq!(
        group.group_secret(),
        before.group_secret(),
        "group secret must not change"
    );
    assert_eq!(group.members(), before.members(), "members must not change");
    assert_eq!(group, before, "group state must not change");
}

/// A commit that changes the flags and carries an unsupported hash id must be
/// rejected without applying the flag change.
#[test]
fn rejected_hash_id_does_not_apply_flags() {
    let mut group = seeded_group();
    let before = group.clone();

    let mut commit = Commit::new(group.epoch() + 1);
    commit.flags = Some(0x01);
    commit.cfg_hash_id = Some(UNSUPPORTED_HASH_ID);

    let err = group
        .apply_commit(commit)
        .expect_err("unsupported hash id must be rejected");
    assert!(matches!(
        err,
        MlsError::UnsupportedHashId(UNSUPPORTED_HASH_ID)
    ));
    assert_group_unchanged(&group, &before);
}

/// A commit that changes the protocol suite and carries an unsupported hash id
/// must be rejected without applying the protocol suite change.
#[test]
fn rejected_hash_id_does_not_apply_proto_suite() {
    let mut group = seeded_group();
    let before = group.clone();

    let mut commit = Commit::new(group.epoch() + 1);
    commit.proto_suite = Some(ProtoSuite {
        major: 0,
        minor: 2,
        ciphersuite_id: 1,
    });
    commit.cfg_hash_id = Some(UNSUPPORTED_HASH_ID);

    let err = group
        .apply_commit(commit)
        .expect_err("unsupported hash id must be rejected");
    assert!(matches!(
        err,
        MlsError::UnsupportedHashId(UNSUPPORTED_HASH_ID)
    ));
    assert_group_unchanged(&group, &before);
}

/// A commit carrying every optional change plus an unsupported hash id must be
/// rejected without applying any of them, including member changes and an
/// explicit group secret.
#[test]
fn rejected_hash_id_does_not_apply_any_field() {
    let mut group = seeded_group();
    let before = group.clone();

    let mut commit = Commit::new(group.epoch() + 1);
    commit.proto_suite = Some(ProtoSuite {
        major: 1,
        minor: 0,
        ciphersuite_id: 1,
    });
    commit.flags = Some(0x7F);
    commit.cfg_hash_id = Some(UNSUPPORTED_HASH_ID);
    commit.cfg_hash = Some(vec![0x99; 32]);
    commit.group_secret = Some(vec![0x55; 32]);
    commit.added_members.push("bob".to_string());
    commit.removed_members.push("alice".to_string());

    let err = group
        .apply_commit(commit)
        .expect_err("unsupported hash id must be rejected");
    assert!(matches!(
        err,
        MlsError::UnsupportedHashId(UNSUPPORTED_HASH_ID)
    ));
    assert_group_unchanged(&group, &before);
}

/// After a rejected commit, the next valid commit for the same epoch must
/// succeed and produce the same state as on a group that never saw the
/// rejected commit.
#[test]
fn valid_commit_after_rejection_matches_untouched_group() {
    let mut rejected_first = seeded_group();
    let mut untouched = seeded_group();

    let mut bad = Commit::new(rejected_first.epoch() + 1);
    bad.flags = Some(0x01);
    bad.cfg_hash_id = Some(UNSUPPORTED_HASH_ID);
    rejected_first
        .apply_commit(bad)
        .expect_err("unsupported hash id must be rejected");

    let mut good = Commit::new(untouched.epoch() + 1);
    good.flags = Some(0x02);
    good.added_members.push("bob".to_string());
    rejected_first
        .apply_commit(good.clone())
        .expect("valid commit must succeed after a rejected one");
    untouched
        .apply_commit(good)
        .expect("valid commit must succeed");

    assert_eq!(rejected_first, untouched);
}

/// A successful commit must still update every field, advance the epoch,
/// derive a new secret, and rebuild the extensions from the new context.
#[test]
fn successful_commit_applies_all_fields() {
    let mut group = seeded_group();
    let previous_secret = group.group_secret().to_vec();
    let new_suite = ProtoSuite {
        major: 0,
        minor: 2,
        ciphersuite_id: 1,
    };

    let mut commit = Commit::new(group.epoch() + 1);
    commit.proto_suite = Some(new_suite);
    commit.flags = Some(0x03);
    commit.cfg_hash_id = Some(1);
    commit.cfg_hash = Some(vec![0x77; 32]);
    commit.added_members.push("bob".to_string());
    commit.removed_members.push("alice".to_string());

    let context = group
        .apply_commit(commit)
        .expect("valid commit must succeed")
        .clone();

    assert_eq!(group.epoch(), 2);
    assert_eq!(context.proto_suite(), new_suite);
    assert_eq!(context.flags(), 0x03);
    assert_eq!(context.cfg_hash_id(), 1);
    assert_eq!(context.cfg_hash(), &[0x77; 32]);
    assert_eq!(
        context.extensions(),
        mls_extensions(new_suite, 0x03, 1, &[0x77; 32]).as_slice()
    );
    assert_eq!(group.members(), &["bob".to_string()]);
    assert_eq!(group.secrets().epoch(), 2);
    assert_ne!(group.group_secret(), previous_secret.as_slice());
}

/// An explicit group secret in a successful commit must replace the secret
/// for the new epoch instead of being derived.
#[test]
fn successful_commit_uses_explicit_group_secret() {
    let mut group = seeded_group();

    let mut commit = Commit::new(group.epoch() + 1);
    commit.group_secret = Some(vec![0x55; 32]);
    group
        .apply_commit(commit)
        .expect("valid commit must succeed");

    assert_eq!(group.epoch(), 2);
    assert_eq!(group.secrets().epoch(), 2);
    assert_eq!(group.group_secret(), &[0x55; 32]);
}

/// Recovery must be all-or-nothing: when a later missing commit fails, the
/// commits applied before it must be discarded and the group left unchanged.
#[test]
fn recovery_failure_in_missing_commit_leaves_group_unchanged() {
    let mut group = seeded_group();
    let before = group.clone();

    let mut first = Commit::new(2);
    first.flags = Some(0x01);
    first.added_members.push("bob".to_string());
    let mut second = Commit::new(3);
    second.flags = Some(0x02);
    second.cfg_hash_id = Some(UNSUPPORTED_HASH_ID);
    let target = Commit::new(4);

    let err = group
        .apply_commit_with_recovery(target, vec![first, second])
        .expect_err("recovery with an invalid missing commit must fail");
    assert!(matches!(
        err,
        MlsError::UnsupportedHashId(UNSUPPORTED_HASH_ID)
    ));
    assert_group_unchanged(&group, &before);
}

/// Recovery must be all-or-nothing: when the target commit fails after every
/// missing commit was applied, the group must be left unchanged.
#[test]
fn recovery_failure_in_target_commit_leaves_group_unchanged() {
    let mut group = seeded_group();
    let before = group.clone();

    let mut first = Commit::new(2);
    first.added_members.push("bob".to_string());
    let second = Commit::new(3);
    let mut target = Commit::new(4);
    target.flags = Some(0x04);
    target.cfg_hash_id = Some(UNSUPPORTED_HASH_ID);

    let err = group
        .apply_commit_with_recovery(target, vec![first, second])
        .expect_err("recovery with an invalid target commit must fail");
    assert!(matches!(
        err,
        MlsError::UnsupportedHashId(UNSUPPORTED_HASH_ID)
    ));
    assert_group_unchanged(&group, &before);
}

/// Recovery with a direct next-epoch target that fails must leave the group
/// unchanged, like a plain `apply_commit`.
#[test]
fn recovery_failure_for_next_epoch_target_leaves_group_unchanged() {
    let mut group = seeded_group();
    let before = group.clone();

    let mut target = Commit::new(group.epoch() + 1);
    target.flags = Some(0x01);
    target.cfg_hash_id = Some(UNSUPPORTED_HASH_ID);

    let err = group
        .apply_commit_with_recovery(target, Vec::new())
        .expect_err("invalid next-epoch target must fail");
    assert!(matches!(
        err,
        MlsError::UnsupportedHashId(UNSUPPORTED_HASH_ID)
    ));
    assert_group_unchanged(&group, &before);
}

/// Successful recovery must produce the same state as applying the missing
/// commits and the target one by one.
#[test]
fn successful_recovery_matches_sequential_application() {
    let mut recovered = seeded_group();
    let mut sequential = seeded_group();

    let mut first = Commit::new(2);
    first.flags = Some(0x01);
    first.added_members.push("bob".to_string());
    let mut second = Commit::new(3);
    second.cfg_hash = Some(vec![0x31; 32]);
    let mut target = Commit::new(4);
    target.removed_members.push("alice".to_string());

    recovered
        .apply_commit_with_recovery(target.clone(), vec![second.clone(), first.clone()])
        .expect("recovery with exact missing epochs must succeed");
    for commit in [first, second, target] {
        sequential
            .apply_commit(commit)
            .expect("sequential commit must succeed");
    }

    assert_eq!(recovered.epoch(), 4);
    assert_eq!(recovered, sequential);
}
