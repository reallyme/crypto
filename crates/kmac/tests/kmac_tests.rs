// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs)]
#![cfg(any(feature = "native", feature = "wasm"))]
#![allow(clippy::expect_used)]

use crypto_core::CryptoError;
use crypto_kmac::{
    derive_kmac256, Kmac256Key, KMAC256_MAX_CONTEXT_LENGTH, KMAC256_MAX_CUSTOMIZATION_LENGTH,
    KMAC256_MAX_KEY_LENGTH, KMAC256_MAX_OUTPUT_LENGTH, KMAC256_MIN_KEY_LENGTH,
};
use hex_literal::hex;
use zeroize::Zeroizing;

#[test]
fn kmac256_matches_nist_sp800_185_sample() {
    let key_bytes: Vec<u8> = (0x40..=0x5f).collect();
    let key = Kmac256Key::from_slice(&key_bytes).expect("NIST key is valid");
    let output = derive_kmac256(
        &key,
        &[0x00, 0x01, 0x02, 0x03],
        b"My Tagged Application",
        64,
    )
    .expect("NIST sample derives");
    let expected = [
        0x20, 0xc5, 0x70, 0xc3, 0x13, 0x46, 0xf7, 0x03, 0xc9, 0xac, 0x36, 0xc6, 0x1c, 0x03, 0xcb,
        0x64, 0xc3, 0x97, 0x0d, 0x0c, 0xfc, 0x78, 0x7e, 0x9b, 0x79, 0x59, 0x9d, 0x27, 0x3a, 0x68,
        0xd2, 0xf7, 0xf6, 0x9d, 0x4c, 0xc3, 0xde, 0x9d, 0x10, 0x4a, 0x35, 0x16, 0x89, 0xf2, 0x7c,
        0xf6, 0xf5, 0x95, 0x1f, 0x01, 0x03, 0xf3, 0x3f, 0x4f, 0x24, 0x87, 0x10, 0x24, 0xd9, 0xc2,
        0x77, 0x73, 0xa8, 0xdd,
    ];
    assert_eq!(output.as_bytes(), expected);
    let allocation = output.as_bytes().as_ptr();
    let owned: Zeroizing<Vec<u8>> = output.into();
    assert_eq!(owned.as_ptr(), allocation);
    assert_eq!(owned.as_slice(), expected);
}

#[test]
fn kmac256_matches_openssl_at_encoding_and_rate_boundaries() {
    // OpenSSL's KMAC256 provides an independent oracle for the key bytepad
    // boundary at 131 bytes and the output length encoding boundary at 32 bytes.
    let cases: [(usize, usize, &[u8], &[u8]); 4] = [
        (
            130,
            0,
            b"",
            &hex!("9de857785b26f6116d8d72fe42e267956e959f4a8a0291da74b4f251f59c84"),
        ),
        (
            131,
            135,
            b"test",
            &hex!("ae4dc1e1452e43e4a988fedc7040e542ac1d33495b42f2c2c006f715b58dce37"),
        ),
        (
            132,
            137,
            b"test",
            &hex!("3389afff89195e6f0f145fea3de0954535fc34d767920589aea1d0cc0f3b74c41a"),
        ),
        (
            131,
            136,
            b"long output",
            &hex!(
                "e8901fab7f29ac2321fa3412114f4b0102d7af8bf48e221ff07339a4322b09ead8
             e0da03f2aeb4f21d008e6cb615ade6e58fd5c46929f9cb47a309662d176d4f2bb
             017ca6fe5b73f8e2437ec99c2ac31fea27761585d122a8ce9f952f5cba7f664
             556499fdf26b5394d3f2f3973e99af7b707812b0c5ea3cc737ad11ae352d3ea
             6d1ebc2d7dd5d6ea3"
            ),
        ),
    ];
    for (key_length, context_length, customization, expected) in cases {
        let key_bytes = Zeroizing::new((0_u8..251).cycle().take(key_length).collect::<Vec<_>>());
        let key = Kmac256Key::from_slice(&key_bytes).expect("fixture key is valid");
        let context = (0_u8..251).cycle().take(context_length).collect::<Vec<_>>();
        let output =
            derive_kmac256(&key, &context, customization, expected.len()).expect("fixture derives");
        assert_eq!(output.as_bytes(), expected, "key length {key_length}");
    }
}

#[test]
fn kmac256_accepts_all_contract_limits_together() {
    let key_bytes = Zeroizing::new(vec![0x42; KMAC256_MAX_KEY_LENGTH]);
    let key = Kmac256Key::from_slice(&key_bytes).expect("maximum key length is valid");
    let context = vec![0x01; KMAC256_MAX_CONTEXT_LENGTH];
    let customization = vec![0x02; KMAC256_MAX_CUSTOMIZATION_LENGTH];
    let output = derive_kmac256(&key, &context, &customization, KMAC256_MAX_OUTPUT_LENGTH)
        .expect("contract limits derive");
    assert_eq!(output.len(), KMAC256_MAX_OUTPUT_LENGTH);
}

#[test]
fn kmac256_rejects_short_keys_and_invalid_output_lengths() {
    let short = Zeroizing::new(vec![0u8; KMAC256_MIN_KEY_LENGTH - 1]);
    let oversized_key = Zeroizing::new(vec![0u8; KMAC256_MAX_KEY_LENGTH + 1]);
    for invalid_key in [&short, &oversized_key] {
        assert_eq!(
            Kmac256Key::from_slice(invalid_key).err(),
            Some(CryptoError::PRIMITIVE_INVALID_PASSWORD)
        );
    }

    let key =
        Kmac256Key::from_slice(&[0x42; KMAC256_MIN_KEY_LENGTH]).expect("minimum KMAC key is valid");
    for length in [0, KMAC256_MAX_OUTPUT_LENGTH + 1] {
        assert_eq!(
            derive_kmac256(&key, b"context", b"", length).err(),
            Some(CryptoError::PRIMITIVE_INVALID_LENGTH)
        );
    }
    let oversized_context = Zeroizing::new(vec![0u8; KMAC256_MAX_CONTEXT_LENGTH + 1]);
    let oversized_customization = Zeroizing::new(vec![0u8; KMAC256_MAX_CUSTOMIZATION_LENGTH + 1]);
    assert_eq!(
        derive_kmac256(&key, &oversized_context, b"", 32).err(),
        Some(CryptoError::PRIMITIVE_INVALID_PARAMETER)
    );
    assert_eq!(
        derive_kmac256(&key, b"", &oversized_customization, 32).err(),
        Some(CryptoError::PRIMITIVE_INVALID_PARAMETER)
    );
}

#[test]
fn cleared_keys_cannot_derive() {
    use zeroize::Zeroize;
    let mut key = Kmac256Key::from_slice(&[1; KMAC256_MIN_KEY_LENGTH]).expect("valid key");
    key.zeroize();
    assert_eq!(
        derive_kmac256(&key, b"context", b"", 32).err(),
        Some(CryptoError::PRIMITIVE_INVALID_PASSWORD)
    );
}
