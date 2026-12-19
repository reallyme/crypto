// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! secp256k1 → JWK adapter
//!
//! Input: 33-byte compressed SEC1 public key
//! Output: EC JWK (secp256k1)

use crate::{CryptoError, EcJwk, JwkOptions};
use crypto_core::sec1_encodings;

const SECP256K1_PUBLIC_KEY_COMPRESSED_LEN: usize =
    crypto_core::contract_constants::secp256k1::SECP256K1_PUBLIC_KEY_COMPRESSED_LEN;

use crate::canonicalize_jwk::canonicalize_jwk;
#[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
use codec_base64url::bytes_to_base64url;

#[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
use crypto_secp256k1::decompress_secp256k1_public_key;

fn coordinates(compressed_sec1: &[u8]) -> Result<(String, String), CryptoError> {
    // Length alone also admits the backend's compact (0x05) extension, which
    // would assign the same public key a second accepted byte representation.
    if compressed_sec1.len() != SECP256K1_PUBLIC_KEY_COMPRESSED_LEN
        || !sec1_encodings::secp256k1(compressed_sec1)
    {
        return Err(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY);
    }

    #[cfg(not(any(feature = "native", all(feature = "wasm", target_arch = "wasm32"))))]
    {
        return Err(CryptoError::PROVIDER_UNSUPPORTED_BACKEND);
    }

    #[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
    {
        let (x, y) = decompress_secp256k1_public_key(compressed_sec1)
            .map_err(crate::error::public_key_error)?;

        let x = zeroize::Zeroizing::new(x);
        let y = zeroize::Zeroizing::new(y);
        Ok((bytes_to_base64url(&x), bytes_to_base64url(&y)))
    }
}

include!("gen/secp256k1_encoders.rs");
