// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! P-256 → JWK adapter
//!
//! Input:
//! - 33-byte compressed SEC1 (0x02 / 0x03 + X)
//! - 65-byte uncompressed SEC1 (0x04 + X + Y)
//!
//! Output:
//! - RFC 7517 EC JWK (P-256)
//! - Compatible with WebCrypto, Go, Swift CryptoKit, EUDI Wallets

use crate::{CryptoError, EcJwk, JwkOptions};

use crate::canonicalize_jwk::canonicalize_jwk;
#[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
use codec_base64url::bytes_to_base64url;
#[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
use crypto_p256::compress_public_key;
#[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
use crypto_p256::decompress_public_key;

fn coordinates(public_key_sec1: &[u8]) -> Result<(String, String), CryptoError> {
    #[cfg(not(any(feature = "native", all(feature = "wasm", target_arch = "wasm32"))))]
    return {
        let _ = public_key_sec1;
        Err(CryptoError::PROVIDER_UNSUPPORTED_BACKEND)
    };

    #[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
    {
        use crypto_core::contract_constants::p256::{
            P256_PUBLIC_KEY_COMPRESSED_LEN, P256_PUBLIC_KEY_UNCOMPRESSED_LEN,
        };
        use zeroize::Zeroizing;

        // Both routes parse the point before exporting coordinates. Only a
        // compressed input needs new storage for its uncompressed form.
        let expanded;
        let uncompressed = match public_key_sec1.len() {
            P256_PUBLIC_KEY_COMPRESSED_LEN => {
                expanded = Zeroizing::new(
                    decompress_public_key(public_key_sec1)
                        .map_err(crate::error::public_key_error)?,
                );
                expanded.as_slice()
            }
            P256_PUBLIC_KEY_UNCOMPRESSED_LEN => {
                let _validated = Zeroizing::new(
                    compress_public_key(public_key_sec1).map_err(crate::error::public_key_error)?,
                );
                public_key_sec1
            }
            _ => return Err(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY),
        };
        let [0x04, coordinates @ ..] = uncompressed else {
            return Err(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY);
        };
        if uncompressed.len() != P256_PUBLIC_KEY_UNCOMPRESSED_LEN {
            return Err(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY);
        }
        let (x, y) = coordinates.split_at(coordinates.len() / 2);
        Ok((bytes_to_base64url(x), bytes_to_base64url(y)))
    }
}

include!("gen/p256_encoders.rs");
