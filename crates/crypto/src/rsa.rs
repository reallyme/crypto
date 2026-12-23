// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! RSA signature verification for PKCS#1 v1.5 and PSS.
#![cfg(feature = "rsa")]

//! RSA signature verification facade over the semantic operation owner.

use crypto_core::CryptoError;

pub use crypto_rsa::{
    RsaHash, RsaPssParams, RsaPublicKeyDerEncoding, RSA_MAX_MODULUS_BITS, RSA_MIN_MODULUS_BITS,
    RSA_PUBLIC_KEY_DER_MAX_LEN, RSA_SIGNATURE_MAX_LEN,
};

pub use crate::operations::signature::verify_rsa_pkcs1v15;
pub use crate::operations::signature::verify_rsa_pss;

/// Public RSA material suitable for JWK publication.
pub use crypto_rsa::RsaSigningPublicKey;

include!("gen/rsa_signing.rs");

/// Strict SHA-2 PSS DER import for certificate signature parameters.
pub use crypto_rsa::parse_rsa_pss_sha2_params;
