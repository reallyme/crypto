// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used, missing_docs)]

use crypto_core::CryptoError;
use envelopes_jwk::JwkOptions;
use envelopes_jwk_multikey::multikey_to_jwk;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn envelope_adapters_preserve_every_canonical_reason() -> Result<(), CryptoError> {
    for &reason in crypto_core::CryptoErrorReason::VALUES {
        if reason.code() == 0 {
            continue;
        }
        let source: envelopes_jwk::CryptoError = CryptoError::try_new(reason)?;
        let adapter: envelopes_jwk_multikey::CryptoError = source;
        assert_eq!(adapter, CryptoError::try_new(reason)?);
    }
    Ok(())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn invalid_public_key_is_not_an_internal_encoding_failure() {
    // The codec checks the byte envelope; the JWK layer rejects this small-order
    // Ed25519 identity. Preserve that originating canonical key rejection.
    let encoded =
        codec_multikey::encode_multikey("ed25519-pub", &[0_u8; 32]).expect("public envelope");
    assert_eq!(
        multikey_to_jwk(&encoded, JwkOptions::default()).err(),
        Some(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn malformed_multibase_remains_an_input_encoding_rejection() {
    assert_eq!(
        multikey_to_jwk("zInvalidKey", JwkOptions::default()).err(),
        Some(CryptoError::PRIMITIVE_INVALID_ENCODING)
    );
}
