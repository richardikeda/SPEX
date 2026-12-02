// SPDX-License-Identifier: MPL-2.0
//! Known-answer tests for group message encryption.
//!
//! Key and nonce are derived deterministically from the group secret, the
//! sender and the message id, so the ciphertext is a pure function of the
//! inputs. The vectors were produced with `chacha20poly1305` 0.10.1 and must
//! not change when the AEAD dependency is upgraded.
use spex_core::types::ProtoSuite;
use spex_mls::{Group, GroupConfig, GroupMessage, MlsError};

const KAT_GROUP_SECRET: &str = "adccf7fba32f63afa2eaca79bbb5306cb65521be08c325a1fde404f25c32b8d8";
const KAT_PLAINTEXT: &[u8] = b"spex-kat-group-message";
const KAT_BODY: &str =
    "a991d04e46bb3a30baabe95f5e90ab006ff350c0670038861df62395a26be2dae0c9a1b1fe75";
const KAT_EMPTY_BODY: &str = "eebd3a7ccf8373945e0a43f55948f8ee";

/// Builds the fixed group used by every vector: suite 0x0001, a constant
/// initial secret and one member. Invariant: no randomness is involved.
fn kat_group() -> Group {
    let suite = ProtoSuite {
        major: 0,
        minor: 1,
        ciphersuite_id: 1,
    };
    let config = GroupConfig::new(suite, 0, 1, vec![0x44; 32]).with_initial_secret(vec![0x07; 32]);
    let mut group = Group::create(config).expect("group");
    group.add_member("alice").expect("add alice");
    group
}

/// Rebuilds a message for the fixed group with the given ciphertext body.
fn kat_message(group: &Group, body: Vec<u8>) -> GroupMessage {
    let reference = group.encrypt("alice", 42, KAT_PLAINTEXT).expect("encrypt");
    GroupMessage::new(
        reference.epoch,
        reference.cfg_hash,
        reference.proto_suite,
        body,
    )
}

/// Verifies that the derived group secret and the ciphertext bytes match the
/// vectors recorded before the AEAD upgrade.
#[test]
fn group_message_ciphertext_matches_pinned_vector() {
    let group = kat_group();
    assert_eq!(hex::encode(group.group_secret()), KAT_GROUP_SECRET);

    let message = group.encrypt("alice", 42, KAT_PLAINTEXT).expect("encrypt");
    assert_eq!(message.epoch, 1);
    assert_eq!(hex::encode(&message.body), KAT_BODY);

    let empty = group.encrypt("alice", 43, b"").expect("encrypt empty");
    assert_eq!(hex::encode(&empty.body), KAT_EMPTY_BODY);
}

/// Verifies that a ciphertext produced before the upgrade still decrypts.
#[test]
fn pinned_group_message_decrypts() {
    let group = kat_group();
    let message = kat_message(&group, hex::decode(KAT_BODY).expect("hex"));
    let plaintext = group.decrypt("alice", 42, &message).expect("decrypt");
    assert_eq!(plaintext, KAT_PLAINTEXT);
}

/// Verifies that the pinned ciphertext is rejected when any byte changes, when
/// the tag is truncated, and when it is opened under another message id.
#[test]
fn pinned_group_message_rejects_tampering() {
    let group = kat_group();
    let body = hex::decode(KAT_BODY).expect("hex");

    for index in [0usize, body.len() / 2, body.len() - 1] {
        let mut tampered = body.clone();
        tampered[index] ^= 0x01;
        let message = kat_message(&group, tampered);
        assert!(
            matches!(
                group.decrypt("alice", 42, &message),
                Err(MlsError::Decryption)
            ),
            "ciphertext with flipped bit in byte {index} must be rejected"
        );
    }

    let truncated = kat_message(&group, body[..body.len() - 1].to_vec());
    assert!(matches!(
        group.decrypt("alice", 42, &truncated),
        Err(MlsError::Decryption)
    ));

    let message = kat_message(&group, body);
    assert!(matches!(
        group.decrypt("alice", 41, &message),
        Err(MlsError::Decryption)
    ));
}
