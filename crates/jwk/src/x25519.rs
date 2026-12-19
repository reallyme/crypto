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

pub(crate) fn is_canonical_identity(public_key: &[u8]) -> bool {
    if public_key.len() != PUBLIC_KEY_LENGTH || public_key[31] > FIELD_PRIME_HIGH_BYTE {
        return false;
    }
    // Agreement accepts non-canonical u-coordinates, but an envelope is a key
    // identifier. Reject p through 2^255-1 as aliases of smaller field values.
    public_key[31] != FIELD_PRIME_HIGH_BYTE
        || public_key[1..31].iter().any(|&byte| byte != 0xff)
        || public_key[0] < FIELD_PRIME_LOW_BYTE
}

fn validate_identity(public_key: &[u8]) -> Result<(), CryptoError> {
    if is_canonical_identity(public_key) {
        Ok(())
    } else {
        Err(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY)
    }
}

include!("gen/x25519_encoders.rs");
