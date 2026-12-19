// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]
#![allow(missing_docs)]
#![cfg(all(feature = "aes", feature = "native"))]

use reallyme_crypto::aes::{
    decrypt, encrypt, Aes256GcmKey, Aes256GcmNonce, CiphertextWithTag, CiphertextWithTagRef,
    DecryptRequest, EncryptRequest, AES_256_GCM_KEY_LENGTH, AES_256_GCM_NONCE_LENGTH,
    AES_256_GCM_TAG_LENGTH,
};
use reallyme_crypto::CryptoError;

const KEY_BYTES: [u8; AES_256_GCM_KEY_LENGTH] = [0x41; AES_256_GCM_KEY_LENGTH];
const NONCE_BYTES: [u8; AES_256_GCM_NONCE_LENGTH] = [0x24; AES_256_GCM_NONCE_LENGTH];
const AAD: &[u8] = b"MLS protocol context";
const PLAINTEXT: &[u8] = b"application message";

#[test]
fn facade_enforces_exact_key_and_nonce_lengths() {
    for length in [0_usize, 31, 33] {
        let bytes = vec![0_u8; length];
        assert!(matches!(
            Aes256GcmKey::from_slice(&bytes),
            Err(CryptoError::PRIMITIVE_INVALID_KEY)
        ));
    }

    for length in [0_usize, 11, 13] {
        let bytes = vec![0_u8; length];
        assert!(matches!(
            Aes256GcmNonce::from_slice(&bytes),
            Err(CryptoError::PRIMITIVE_INVALID_NONCE)
        ));
    }
}

#[test]
fn facade_appends_and_requires_the_full_authentication_tag() {
    let key = key();
    let nonce = nonce();
    let ciphertext = encrypt(&EncryptRequest {
        key: &key,
        nonce,
        aad: AAD,
        plaintext: PLAINTEXT,
    })
    .expect("valid encryption must succeed");
    assert_eq!(
        ciphertext.as_bytes().len(),
        PLAINTEXT.len() + AES_256_GCM_TAG_LENGTH
    );

    for length in 0..AES_256_GCM_TAG_LENGTH {
        assert!(matches!(
            CiphertextWithTag::from_vec(vec![0_u8; length]),
            Err(CryptoError::PRIMITIVE_INVALID_LENGTH)
        ));
    }
}

#[test]
fn facade_rejects_wrong_key_nonce_and_aad() {
    let key = key();
    let nonce = nonce();
    let ciphertext = encrypt(&EncryptRequest {
        key: &key,
        nonce,
        aad: AAD,
        plaintext: PLAINTEXT,
    })
    .expect("valid encryption must succeed");
    let wrong_key = Aes256GcmKey::from_slice(&[0x42; AES_256_GCM_KEY_LENGTH])
        .expect("test key has the required length");
    let wrong_nonce = Aes256GcmNonce::from_slice(&[0x25; AES_256_GCM_NONCE_LENGTH])
        .expect("test nonce has the required length");

    assert_authentication_failure(decrypt(&DecryptRequest {
        key: &wrong_key,
        nonce,
        aad: AAD,
        ciphertext: ciphertext.as_view(),
    }));
    assert_authentication_failure(decrypt(&DecryptRequest {
        key: &key,
        nonce: wrong_nonce,
        aad: AAD,
        ciphertext: ciphertext.as_view(),
    }));
    assert_authentication_failure(decrypt(&DecryptRequest {
        key: &key,
        nonce,
        aad: b"different context",
        ciphertext: ciphertext.as_view(),
    }));
}

#[test]
fn facade_rejects_independent_ciphertext_and_tag_modification() {
    let key = key();
    let nonce = nonce();
    let ciphertext = encrypt(&EncryptRequest {
        key: &key,
        nonce,
        aad: AAD,
        plaintext: PLAINTEXT,
    })
    .expect("valid encryption must succeed");

    let mut modified_ciphertext = ciphertext.as_bytes().to_vec();
    modified_ciphertext[0] ^= 0x80;
    let modified_ciphertext = CiphertextWithTag::from_vec(modified_ciphertext)
        .expect("mutation preserves the ciphertext shape");
    assert_authentication_failure(decrypt(&DecryptRequest {
        key: &key,
        nonce,
        aad: AAD,
        ciphertext: modified_ciphertext.as_view(),
    }));

    let mut modified_tag = ciphertext.into_vec();
    let last = modified_tag
        .len()
        .checked_sub(1)
        .expect("authenticated ciphertext always contains a tag");
    modified_tag[last] ^= 0x01;
    let modified_tag =
        CiphertextWithTag::from_vec(modified_tag).expect("mutation preserves the tag shape");
    assert_authentication_failure(decrypt(&DecryptRequest {
        key: &key,
        nonce,
        aad: AAD,
        ciphertext: modified_tag.as_view(),
    }));
}

fn key() -> Aes256GcmKey {
    Aes256GcmKey::from_slice(&KEY_BYTES).expect("test key has the required length")
}

fn nonce() -> Aes256GcmNonce {
    Aes256GcmNonce::from_slice(&NONCE_BYTES).expect("test nonce has the required length")
}

fn assert_authentication_failure(result: Result<zeroize::Zeroizing<Vec<u8>>, CryptoError>) {
    assert!(matches!(
        result,
        Err(CryptoError::PRIMITIVE_AUTHENTICATION_FAILED)
    ));
}

#[test]
fn borrowed_record_validates_tag_before_open_without_copying() {
    let record = [0x42; AES_256_GCM_TAG_LENGTH + 1];
    for length in 0..AES_256_GCM_TAG_LENGTH {
        assert!(matches!(
            CiphertextWithTagRef::from_slice(&record[..length]),
            Err(CryptoError::PRIMITIVE_INVALID_LENGTH)
        ));
    }
    for input in [&record[..AES_256_GCM_TAG_LENGTH], &record[..]] {
        let view = CiphertextWithTagRef::from_slice(input).expect("complete tag");
        assert!(core::ptr::eq(view.as_bytes(), input));
        let owner = CiphertextWithTag::from_vec(input.to_vec()).expect("complete tag");
        assert!(core::ptr::eq(owner.as_view().as_bytes(), owner.as_bytes()));
    }
}
