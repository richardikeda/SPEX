// SPDX-License-Identifier: MPL-2.0
//! Known-answer test for the encrypted local state format.
//!
//! The fixture below was written by `save_state` before the `argon2` 0.6 and
//! `base64` 0.23 upgrades. Loading it proves that the Argon2id key derivation
//! (default parameters), the ChaCha20-Poly1305 decryption, and the base64
//! encoding stay byte-compatible, so state files written by earlier builds
//! remain readable after a dependency update.
use std::{env, fs};

use spex_client::load_state;

const KAT_PASSPHRASE: &str = "spex-kat-passphrase";

/// Encrypted state wrapper produced with argon2 0.5.3 / chacha20poly1305 0.10.1
/// / base64 0.22.1. It contains only synthetic identity values.
const KAT_ENCRYPTED_STATE: &str = r#"{
  "format": "spex_encrypted_state",
  "version": 1,
  "kdf": "argon2id",
  "salt_base64": "57exIigkvRQbEPhgsr98OQ==",
  "nonce_base64": "xzDl6oMDQDp/+tLO",
  "ciphertext_base64": "lAGjhJXrf3+n/01Nt7dGHv2kbDwsPgqqrfOkTcmLZBtOV38BDvjxfne1gGdD7TBbSnwYWvr5x9JhhaRv9IEZRqbyW7iZHvLz6Fay5T/7k9nweoXjw7B/qWN7su5q20GRoKFjwN5LoM6Ceh/KZyM/+J4qdtdD6naOSf+iRPn4mm/ZODOI8ZVx5i4xyrkbSPVHmrgDlfCgpPvix/kW3xBMD32I2IGJ49KFNkk3FSJD91na946+Rw5S1l85IIczwMKiQ7kvGhxH1g9NYCwG4QsI+jygi4XNwU8oL58gMXDcWZbDOgPFt6ebzRpTnyRpeJSVPTAiKjswpR7G8zzfOhfNkdBdBaGd+CXbQvMakiMKD/Udf8+4KcgZznyqOtrcqXUXeisCSD0MzAu//O9FpdY0MjcK6G9dQ3evEXt65A8xDdVMf/V00jvwRsgm1/33wyT+4+ONY0b9wvSJNXg1YWFGtiU7N2Jiv0ll3bdAkxheaOpx/pBOhpBCpiTiKgvp0wswp6VF0tZSKp8lFllLPZKkrxKY33Or3fXvMwAc7LOGlhLZ5FBu89vncPaXTujw8kSOpEgScF0n3mP0Bs/vPVeZg6+ag7seYUulJIhkSyw/oWyzuYBOnaqbSx9pQsicqBh4TFRlpho7YrTCQLiNjM1sjCMnEnXGPy6NfH+x04s1fDmbIuXXkGVHVL4VC28Ml0K2qyPJEq6DRLpmJF91OIg1tnUMJOng+nyM3e7iwTGIVNpg1MnU6xmxUpkIm+KRPmJDMBTDG4khNAB+lMOpPTOIap+eUfHIiWjBuGNe3wj4USg8yITJzH4OgEsn"
}"#;

/// Loads the pinned pre-upgrade state file, then checks that a wrong
/// passphrase, a tampered ciphertext and a nonce of the wrong length are all
/// rejected with explicit errors.
///
/// Both the positive and the negative cases live in one test because the state
/// location and passphrase are process-wide environment variables.
#[test]
fn loads_state_file_written_before_dependency_upgrade() {
    let dir = tempfile::tempdir().expect("temp dir");
    let state_path = dir.path().join("state.json");
    let passphrase_path = dir.path().join("passphrase.txt");
    fs::write(&state_path, KAT_ENCRYPTED_STATE).expect("write fixture");
    fs::write(&passphrase_path, KAT_PASSPHRASE).expect("write passphrase");

    env::set_var("SPEX_STATE_PASSPHRASE_FILE", &passphrase_path);
    env::set_var("SPEX_STATE_PATH", &state_path);

    let loaded = load_state().expect("pinned state file must decrypt");
    let identity = loaded.identity.expect("fixture contains an identity");
    assert_eq!(identity.user_id_hex, "a1".repeat(32));
    assert_eq!(identity.signing_key_hex, "b2".repeat(32));
    assert_eq!(identity.verifying_key_hex, "c3".repeat(32));
    assert_eq!(identity.device_id_hex, "d4".repeat(16));
    assert_eq!(identity.device_nonce_hex, "e5".repeat(16));

    // Negative: a different passphrase derives a different key and must fail
    // authentication instead of returning garbage state.
    fs::write(&passphrase_path, "spex-kat-passphrasf").expect("write wrong passphrase");
    assert!(load_state().is_err());
    fs::write(&passphrase_path, KAT_PASSPHRASE).expect("restore passphrase");

    // Negative: changing one ciphertext character must fail AEAD verification.
    let tampered = KAT_ENCRYPTED_STATE.replacen("lAGjhJXr", "lAGjhJXs", 1);
    assert_ne!(tampered, KAT_ENCRYPTED_STATE);
    fs::write(&state_path, tampered).expect("write tampered fixture");
    assert!(load_state().is_err());

    // Negative: a nonce of the wrong length comes from an untrusted file and
    // must produce an explicit error, never a panic. "AAAAAAAAAAAAAAA=" is 11
    // zero bytes and "AAAAAAAAAAAAAAAAAA==" is 13.
    for bad_nonce in ["AAAAAAAAAAAAAAA=", "AAAAAAAAAAAAAAAAAA==", ""] {
        let malformed = KAT_ENCRYPTED_STATE.replacen("xzDl6oMDQDp/+tLO", bad_nonce, 1);
        assert_ne!(malformed, KAT_ENCRYPTED_STATE);
        fs::write(&state_path, malformed).expect("write malformed fixture");
        let error = load_state().expect_err("wrong nonce length must be rejected");
        assert!(
            error.to_string().contains("invalid state nonce length"),
            "unexpected error for nonce {bad_nonce:?}: {error}"
        );
    }

    env::remove_var("SPEX_STATE_PASSPHRASE_FILE");
    env::remove_var("SPEX_STATE_PATH");
}
