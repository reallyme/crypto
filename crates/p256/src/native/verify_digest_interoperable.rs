// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};

include!("../gen/verify_digest_interoperable.rs");

/// Verifies canonical DER over a SHA-256/384/512 digest with PKI ECDSA
/// semantics. Both high-S and low-S are valid; protocol replay defenses must
/// bind the message rather than treating signature bytes as a unique identity.
pub fn verify_p256_digest_der_interoperable(
    public_key_sec1: &[u8],
    digest: &[u8],
    signature_der: &[u8],
) -> Result<(), CryptoError> {
    validate_digest_width(digest)?;
    let public_key = super::encoding::parse_public_key(public_key_sec1)?;
    let key = VerifyingKey::from(public_key);
    let signature =
        Signature::from_der(signature_der).map_err(|_| CryptoError::PRIMITIVE_INVALID_SIGNATURE)?;
    key.verify_prehash(digest, &signature)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_SIGNATURE)
}
