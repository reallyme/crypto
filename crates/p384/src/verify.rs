// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use ecdsa::signature::hazmat::PrehashVerifier;
use p384::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha384};

include!("gen/verify.rs");

/// Verify a DER-encoded P-384 ECDSA signature over `message`.
///
/// P-384 signatures are not canonicalized to low-S here. JOSE, PKI, and
/// government-profile ecosystems generally define validity over ECDSA rather
/// than a unique signature representation, so rejecting high-S signatures
/// would reduce interoperability with otherwise conforming implementations.
pub fn verify_p384_sha384_message_der(
    signature_der: &[u8],
    message: &[u8],
    public_key_sec1: &[u8],
) -> Result<(), CryptoError> {
    let public_key = crate::encoding::parse_public_key(public_key_sec1)?;
    let verifying_key = VerifyingKey::from(public_key);
    let signature = Signature::from_der(signature_der)
        .map_err(|_| crypto_core::CryptoError::PRIMITIVE_INVALID_SIGNATURE)?;
    if verifying_key
        .verify_prehash(&Sha384::digest(message), &signature)
        .is_ok()
    {
        Ok(())
    } else {
        Err(crypto_core::CryptoError::PRIMITIVE_INVALID_SIGNATURE)
    }
}
