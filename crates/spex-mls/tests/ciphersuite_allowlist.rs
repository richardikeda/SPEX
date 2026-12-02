// SPDX-License-Identifier: MPL-2.0
//! Tests for the explicit MLS cipher suite allowlist.
//!
//! Invariant: SPEX accepts a cipher suite only when it is on the allowlist.
//! A suite the crypto provider implements (such as `0x0002`, P-256) is still
//! rejected, on group creation, on commit, and when building an MLS client.
use spex_core::types::ProtoSuite;
use spex_mls::{
    is_allowed_ciphersuite, Commit, Group, GroupConfig, MlsError, MlsRsClient, MlsRsError,
    ALLOWED_CIPHERSUITE_IDS,
};

/// Identifiers that must be rejected: provider-supported RFC 9420 suites other
/// than `0x0001`, the reserved zero value, and arbitrary unknown values.
const REJECTED_CIPHERSUITE_IDS: [u16; 9] = [0, 2, 3, 4, 5, 6, 7, 0x5566, u16::MAX];

/// Builds a protocol suite with the SPEX protocol version and the given suite.
fn suite(ciphersuite_id: u16) -> ProtoSuite {
    ProtoSuite {
        major: 0,
        minor: 1,
        ciphersuite_id,
    }
}

/// Builds a group configuration for the given cipher suite.
fn config(ciphersuite_id: u16) -> GroupConfig {
    GroupConfig::new(suite(ciphersuite_id), 0, 1, vec![0x21; 32])
}

/// Pins the allowlist content, so widening it is a visible, reviewed change.
#[test]
fn allowlist_contains_only_the_reviewed_suite() {
    assert_eq!(ALLOWED_CIPHERSUITE_IDS, &[0x0001]);
    assert!(is_allowed_ciphersuite(0x0001));
    for id in REJECTED_CIPHERSUITE_IDS {
        assert!(
            !is_allowed_ciphersuite(id),
            "suite {id:#06x} must not be allowed"
        );
    }
}

/// Verifies that a group is created for the allowed suite and for no other.
#[test]
fn group_creation_rejects_suites_outside_the_allowlist() {
    assert!(Group::create(config(0x0001)).is_ok());

    for id in REJECTED_CIPHERSUITE_IDS {
        match Group::create(config(id)) {
            Err(MlsError::UnsupportedCipherSuite(rejected)) => assert_eq!(rejected, id),
            Err(other) => panic!("suite {id:#06x}: unexpected error {other}"),
            Ok(_) => panic!("suite {id:#06x}: group must not be created"),
        }
    }
}

/// Verifies that a commit cannot move a group to a suite outside the
/// allowlist, and that a rejected commit leaves the group unchanged.
#[test]
fn commit_rejects_suite_change_outside_the_allowlist() {
    let mut group = Group::create(config(0x0001)).expect("group");
    let epoch_before = group.epoch();
    let context_before = group.context().clone();
    let secret_before = group.group_secret().to_vec();

    for id in REJECTED_CIPHERSUITE_IDS {
        let mut commit = Commit::new(epoch_before + 1);
        commit.proto_suite = Some(suite(id));
        // Other fields are set too, to prove nothing is applied on rejection.
        commit.flags = Some(0x7f);

        match group.apply_commit(commit) {
            Err(MlsError::UnsupportedCipherSuite(rejected)) => assert_eq!(rejected, id),
            Err(other) => panic!("suite {id:#06x}: unexpected error {other}"),
            Ok(_) => panic!("suite {id:#06x}: commit must be rejected"),
        }
        assert_eq!(group.epoch(), epoch_before);
        assert_eq!(group.context(), &context_before);
        assert_eq!(group.group_secret(), secret_before.as_slice());
    }

    // A commit that keeps the allowed suite is still applied.
    let mut commit = Commit::new(epoch_before + 1);
    commit.proto_suite = Some(suite(0x0001));
    group.apply_commit(commit).expect("allowed suite commit");
    assert_eq!(group.epoch(), epoch_before + 1);
}

/// Verifies that the MLS client is built for the allowed suite and refuses
/// provider-supported suites that are not on the allowlist.
#[test]
fn mls_client_rejects_suites_outside_the_allowlist() {
    assert!(MlsRsClient::new(suite(0x0001), b"alice".to_vec()).is_ok());

    for id in REJECTED_CIPHERSUITE_IDS {
        match MlsRsClient::new(suite(id), b"alice".to_vec()) {
            Err(MlsRsError::UnsupportedCipherSuite(rejected)) => assert_eq!(rejected, id),
            Err(other) => panic!("suite {id:#06x}: unexpected error {other}"),
            Ok(_) => panic!("suite {id:#06x}: client must not be created"),
        }
    }
}
