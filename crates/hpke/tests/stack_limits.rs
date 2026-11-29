// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exercise release-mode NIST entrypoints without hybrid-sized caller stacks.

#![cfg(all(
    feature = "base-p256-aes128gcm",
    not(debug_assertions),
    not(target_arch = "wasm32")
))]
#![allow(clippy::expect_used)]

use crypto_hpke::{
    base_p256::{open, seal, P256RecipientKey, PRIVATE_KEY_LEN},
    derive_keypair_from_ikm, open_base, seal_base, HpkeError, HpkeOpenRequest, HpkeSealRequest,
    HpkeSuite, HPKE_DHKEM_P256_HKDF_SHA256_AES128GCM,
};
use zeroize::Zeroizing;

const CALLER_STACK_BYTES: usize = 131_072;
const LARGE_CALLER_STACK_BYTES: usize = 262_144;
const INFO: &[u8] = b"stack-limit-test";
const PLAINTEXT: &[u8] = b"protected record";

#[test]
fn bounded_p256_profile_works_on_a_128_kib_stack() {
    let worker = std::thread::Builder::new()
        .stack_size(CALLER_STACK_BYTES)
        .spawn(|| -> Result<(), HpkeError> {
            let mut private = Zeroizing::new([0; PRIVATE_KEY_LEN]);
            private[PRIVATE_KEY_LEN - 1] = 1;
            let recipient = P256RecipientKey::import(private.as_slice())?;
            let sealed = seal(recipient.public_key(), INFO, PLAINTEXT)?;
            let opened = open(&recipient, &sealed.enc, INFO, &sealed.ciphertext)?;
            assert_eq!(opened.as_slice(), PLAINTEXT);
            assert!(matches!(
                P256RecipientKey::import(&[0; PRIVATE_KEY_LEN]),
                Err(HpkeError::PRIMITIVE_INVALID_PRIVATE_KEY)
            ));
            Ok(())
        })
        .expect("test worker must start");
    worker
        .join()
        .expect("test worker must not panic")
        .expect("valid P-256 record");
}

#[test]
fn generic_nist_kems_fit_their_documented_stack_budgets() {
    let mut suites = vec![HPKE_DHKEM_P256_HKDF_SHA256_AES128GCM];
    if cfg!(all(
        feature = "kem-dh-p384",
        feature = "kdf-hkdf-sha384",
        feature = "aead-aes256-gcm"
    )) {
        suites.push(crypto_hpke::HPKE_DHKEM_P384_HKDF_SHA384_AES256GCM);
    }
    if cfg!(all(
        feature = "kem-dh-p521",
        feature = "kdf-hkdf-sha512",
        feature = "aead-aes256-gcm"
    )) {
        suites.push(crypto_hpke::HPKE_DHKEM_P521_HKDF_SHA512_AES256GCM);
    }
    for suite in suites {
        let stack_bytes = if suite == HPKE_DHKEM_P256_HKDF_SHA256_AES128GCM {
            CALLER_STACK_BYTES
        } else {
            LARGE_CALLER_STACK_BYTES
        };
        let worker = std::thread::Builder::new()
            .stack_size(stack_bytes)
            .spawn(move || generic_round_trip(suite))
            .expect("test worker must start");
        worker
            .join()
            .expect("test worker must not panic")
            .expect("valid NIST record");
    }
}

fn generic_round_trip(suite: HpkeSuite) -> Result<(), HpkeError> {
    let ikm = Zeroizing::new([0x19; PRIVATE_KEY_LEN]);
    let key = derive_keypair_from_ikm(suite, ikm.as_slice())?;
    let sealed = seal_base(&HpkeSealRequest {
        suite,
        recipient_public_key: &key.public_key,
        info: INFO,
        aad: &[],
        plaintext: PLAINTEXT,
    })?;
    let opened = open_base(&HpkeOpenRequest {
        suite,
        recipient_private_key: key.private_key(),
        encapsulated_key: &sealed.encapsulated_key,
        info: INFO,
        aad: &[],
        ciphertext: &sealed.ciphertext,
    })?;
    assert_eq!(opened.plaintext.as_slice(), PLAINTEXT);
    Ok(())
}
