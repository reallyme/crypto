// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::{sec1_encodings, CryptoError};
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::PublicKey;

const SECP256K1_PUBLIC_KEY_COMPRESSED_LEN: usize =
    crypto_core::contract_constants::secp256k1::SECP256K1_PUBLIC_KEY_COMPRESSED_LEN;

// k256 also parses compact (0x05) points. Keep the public boundary on the
// documented compressed/uncompressed encodings before validating the point.
pub(super) fn parse_public_key(bytes: &[u8]) -> Result<PublicKey, CryptoError> {
    if !sec1_encodings::secp256k1(bytes) {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }
    PublicKey::from_sec1_bytes(bytes).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)
}

// Identity conversion checks compressed shape only. Decompression also parses the point.
fn validate_encoding(pubkey: &[u8]) -> Result<(), CryptoError> {
    if pubkey.len() != SECP256K1_PUBLIC_KEY_COMPRESSED_LEN || !sec1_encodings::secp256k1(pubkey) {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }
    Ok(())
}

include!("../gen/encoding.rs");
