// SPDX-License-Identifier: MPL-2.0
//! Known-answer test for envelope payload encryption.
//!
//! `encrypt_payload_with_aead` uses a random nonce, so the vector is a
//! ciphertext produced with `chacha20poly1305` 0.10.1 that must keep
//! decrypting after an AEAD dependency upgrade.
use spex_client::{decrypt_payload_with_aead, encrypt_payload_with_aead};

const KAT_GROUP_SECRET: [u8; 32] = [0x5a; 32];
const KAT_AAD: &[u8] = b"spex-kat-aad";
const KAT_PLAINTEXT: &[u8] = b"spex-kat-envelope-payload";
const KAT_CIPHERTEXT: &str = "47d826d32bb041d6ea87be7932c4a44512412d84e468a64ba8f5937aa04e4a46\
     01a9bdee920f19e37be4e5ed63ea0e3f57e3bbdf3f";

/// Decodes the pinned ciphertext (12-byte nonce followed by ciphertext and tag).
fn kat_ciphertext() -> Vec<u8> {
    hex::decode(KAT_CIPHERTEXT).expect("vector must be valid hex")
}

/// Verifies that a payload encrypted before the upgrade still decrypts.
#[test]
fn pinned_envelope_payload_decrypts() {
    let plaintext = decrypt_payload_with_aead(&KAT_GROUP_SECRET, &kat_ciphertext(), KAT_AAD)
        .expect("pinned payload must decrypt");
    assert_eq!(plaintext, KAT_PLAINTEXT);
}

/// Verifies that a fresh encryption round-trips and uses a fresh nonce.
#[test]
fn envelope_payload_round_trips_with_fresh_nonce() {
    let first =
        encrypt_payload_with_aead(&KAT_GROUP_SECRET, KAT_PLAINTEXT, KAT_AAD).expect("encrypt");
    let second =
        encrypt_payload_with_aead(&KAT_GROUP_SECRET, KAT_PLAINTEXT, KAT_AAD).expect("encrypt");
    assert_eq!(first.len(), kat_ciphertext().len());
    assert_ne!(first[..12], second[..12]);
    assert_eq!(
        decrypt_payload_with_aead(&KAT_GROUP_SECRET, &first, KAT_AAD).expect("decrypt"),
        KAT_PLAINTEXT
    );
}

/// Verifies that the pinned payload is rejected for a tampered nonce,
/// ciphertext or tag, different additional data, another key, and a payload
/// shorter than the nonce.
#[test]
fn pinned_envelope_payload_rejects_tampering() {
    let ciphertext = kat_ciphertext();

    for index in [0usize, 12, ciphertext.len() - 1] {
        let mut tampered = ciphertext.clone();
        tampered[index] ^= 0x01;
        assert!(
            decrypt_payload_with_aead(&KAT_GROUP_SECRET, &tampered, KAT_AAD).is_err(),
            "payload with flipped bit in byte {index} must be rejected"
        );
    }

    assert!(decrypt_payload_with_aead(&KAT_GROUP_SECRET, &ciphertext, b"spex-kat-aae").is_err());

    let mut other_secret = KAT_GROUP_SECRET;
    other_secret[0] ^= 0x01;
    assert!(decrypt_payload_with_aead(&other_secret, &ciphertext, KAT_AAD).is_err());

    assert!(decrypt_payload_with_aead(&KAT_GROUP_SECRET, &ciphertext[..11], KAT_AAD).is_err());
}
