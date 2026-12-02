// SPDX-License-Identifier: MPL-2.0
//! Known-answer tests that pin the byte-level output of the cryptographic
//! dependencies used by `spex-core`.
//!
//! These vectors must never change when a dependency is upgraded: a different
//! Ed25519 signature or Argon2id output is a protocol-breaking change, not a
//! maintenance update. The Argon2id vector was produced with `argon2` 0.5.3
//! before the upgrade to 0.6; the Ed25519 vector is RFC 8032 section 7.1,
//! TEST 1.
use ed25519_dalek::Signature;
use spex_core::{
    pow::{generate_puzzle_output, verify_puzzle_output, PowParams},
    sign::{
        ed25519_sign_hash, ed25519_signing_key_from_seed, ed25519_verify_hash, ed25519_verify_key,
    },
};

const RFC8032_TEST1_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const RFC8032_TEST1_PUBLIC_KEY: &str =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const RFC8032_TEST1_SIGNATURE: &str =
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
     5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

const POW_KAT_RECIPIENT_KEY: [u8; 32] = [0x11; 32];
const POW_KAT_PUZZLE_INPUT: &[u8] = b"spex-kat-puzzle-input";
const POW_KAT_OUTPUT: &str = "6d4733e642512447a9ff45ba7d9c073a2b18b71fc56a5db38c980ceef890be6d";

/// Decodes a hex test vector, panicking on malformed fixtures because the
/// vectors are compile-time constants owned by this file.
fn decode_vector(hex_text: &str) -> Vec<u8> {
    hex::decode(hex_text).expect("test vector must be valid hex")
}

/// Verifies that key derivation and signing reproduce RFC 8032 TEST 1 exactly.
/// Invariant: Ed25519 is deterministic, so the signature bytes are fixed.
#[test]
fn ed25519_matches_rfc8032_test_vector_1() {
    let signing_key = ed25519_signing_key_from_seed(&decode_vector(RFC8032_TEST1_SEED))
        .expect("RFC 8032 seed is 32 bytes");
    let verifying_key = ed25519_verify_key(&signing_key);
    assert_eq!(
        hex::encode(verifying_key.to_bytes()),
        RFC8032_TEST1_PUBLIC_KEY
    );

    let signature = ed25519_sign_hash(&signing_key, b"");
    assert_eq!(hex::encode(signature.to_bytes()), RFC8032_TEST1_SIGNATURE);
    assert!(ed25519_verify_hash(&verifying_key, b"", &signature).is_ok());
}

/// Verifies that the pinned RFC 8032 signature is rejected for a different
/// message, for a tampered signature, and under an unrelated public key.
#[test]
fn ed25519_rfc8032_vector_rejects_tampering() {
    let signing_key = ed25519_signing_key_from_seed(&decode_vector(RFC8032_TEST1_SEED))
        .expect("RFC 8032 seed is 32 bytes");
    let verifying_key = ed25519_verify_key(&signing_key);
    let signature_bytes: [u8; 64] = decode_vector(RFC8032_TEST1_SIGNATURE)
        .try_into()
        .expect("RFC 8032 signature is 64 bytes");
    let signature = Signature::from_bytes(&signature_bytes);

    assert!(ed25519_verify_hash(&verifying_key, b"x", &signature).is_err());

    for index in [0usize, 31, 32, 63] {
        let mut tampered = signature_bytes;
        tampered[index] ^= 0x01;
        let tampered_signature = Signature::from_bytes(&tampered);
        assert!(
            ed25519_verify_hash(&verifying_key, b"", &tampered_signature).is_err(),
            "signature with flipped bit in byte {index} must be rejected"
        );
    }

    let other_key = ed25519_signing_key_from_seed(&[0x42; 32]).expect("32-byte seed");
    let other_verifying_key = ed25519_verify_key(&other_key);
    assert!(ed25519_verify_hash(&other_verifying_key, b"", &signature).is_err());
}

/// Verifies that the Argon2id PoW output for the minimum policy parameters is
/// byte-identical to the vector recorded before the `argon2` upgrade.
#[test]
fn argon2id_pow_output_matches_pinned_vector() {
    let output = generate_puzzle_output(
        &POW_KAT_RECIPIENT_KEY,
        POW_KAT_PUZZLE_INPUT,
        PowParams::minimum(),
    )
    .expect("minimum PoW parameters are valid");
    assert_eq!(hex::encode(&output), POW_KAT_OUTPUT);

    let accepted = verify_puzzle_output(
        &POW_KAT_RECIPIENT_KEY,
        POW_KAT_PUZZLE_INPUT,
        &output,
        PowParams::minimum(),
    )
    .expect("verification must not error for valid parameters");
    assert!(accepted);
}

/// Verifies that the verifier rejects the pinned PoW vector when the expected
/// output, the puzzle input, or the recipient key differs by a single bit.
#[test]
fn argon2id_pow_pinned_vector_rejects_tampering() {
    let expected = decode_vector(POW_KAT_OUTPUT);
    let params = PowParams::minimum();

    let mut tampered_output = expected.clone();
    tampered_output[0] ^= 0x01;
    assert!(!verify_puzzle_output(
        &POW_KAT_RECIPIENT_KEY,
        POW_KAT_PUZZLE_INPUT,
        &tampered_output,
        params
    )
    .expect("verification must not error for valid parameters"));

    assert!(!verify_puzzle_output(
        &POW_KAT_RECIPIENT_KEY,
        b"spex-kat-puzzle-inpuu",
        &expected,
        params
    )
    .expect("verification must not error for valid parameters"));

    let mut other_recipient = POW_KAT_RECIPIENT_KEY;
    other_recipient[31] ^= 0x01;
    assert!(
        !verify_puzzle_output(&other_recipient, POW_KAT_PUZZLE_INPUT, &expected, params)
            .expect("verification must not error for valid parameters")
    );
}
