// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! X25519 → JWK adapter
//!
//! Input:
//! - Raw 32-byte X25519 public key
//!
//! Output:
//! - RFC 8037 OKP JWK
//! - Compatible with JOSE, DID, and EUDI Wallets
//!
//! Example JWK:
//!
//! ```json
//! {
//!   "kty": "OKP",
//!   "crv": "X25519",
//!   "x": "<base64url>",
//!   "alg": "ECDH-ES",
//!   "use": "enc"
//! }
//! ```

use crate::{CryptoError, JwkOptions};

use crate::canonicalize_jwk::canonicalize_jwk;
use codec_base64url::bytes_to_base64url;

pub use crate::jwk::X25519Jwk;

const PUBLIC_KEY_LENGTH: usize = 32;
const FIELD_PRIME_LOW_BYTE: u8 = 0xed;
const FIELD_PRIME_HIGH_BYTE: u8 = 0x7f;

// Canonical (u < 2^255 - 19) Curve25519 low-order u-coordinates.
// Non-canonical low-order encodings (p, p + 1, 2p - 1) are already rejected by
// the u < p check below.
const CANONICAL_LOW_ORDER_POINTS: [[u8; PUBLIC_KEY_LENGTH]; 5] = [
    [0x00; PUBLIC_KEY_LENGTH],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

pub(crate) fn is_canonical_identity(public_key: &[u8]) -> bool {
    if public_key.len() != PUBLIC_KEY_LENGTH || public_key[31] > FIELD_PRIME_HIGH_BYTE {
        return false;
    }
    // Agreement accepts non-canonical u-coordinates, but an envelope is a key
    // identifier. Reject p through 2^255-1 as aliases of smaller field values,
    // and reject non-contributory low-order points.
    let canonical = public_key[31] != FIELD_PRIME_HIGH_BYTE
        || public_key[1..31].iter().any(|&byte| byte != 0xff)
        || public_key[0] < FIELD_PRIME_LOW_BYTE;
    canonical
        && !CANONICAL_LOW_ORDER_POINTS
            .iter()
            .any(|low_order| low_order.as_slice() == public_key)
}

fn validate_identity(public_key: &[u8]) -> Result<(), CryptoError> {
    if is_canonical_identity(public_key) {
        Ok(())
    } else {
        Err(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY)
    }
}

include!("gen/x25519_encoders.rs");
