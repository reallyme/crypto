// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ed25519 → JWK adapter
//!
//! Input:
//! - Raw 32-byte Ed25519 public key
//!
//! Output:
//! - RFC 7517 / 8037 OKP JWK
//! - Compatible with WebCrypto, JOSE, DID, and EUDI Wallets

use crate::{CryptoError, JwkOptions};

use crate::canonicalize_jwk::canonicalize_jwk;
use codec_base64url::bytes_to_base64url;

pub use crate::jwk::Ed25519Jwk;

fn validate_identity(public_key: &[u8]) -> Result<(), CryptoError> {
    crypto_ed25519::validate_public_key_identity(public_key).map_err(crate::error::public_key_error)
}

include!("gen/ed25519_encoders.rs");
