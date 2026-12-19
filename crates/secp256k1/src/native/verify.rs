// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// verify.rs

use crypto_core::CryptoError;
use ecdsa::elliptic_curve::scalar::IsHigh;
use ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Verifies a 64-byte compact secp256k1 ECDSA signature over `message`.
///
/// The public API accepts the original message, hashes it exactly once with
/// SHA-256, and verifies the supplied compact `r || s` signature against that
/// digest. Use the prehash trait here deliberately: k256's high-level
/// `Verifier` hashes its input as a message, which would otherwise verify
/// SHA-256(SHA-256(message)).
///
/// Returns `Ok(())` only for a valid signature. Malformed keys/signatures and
/// well-formed signatures that do not verify all fail closed with typed errors.
/// Enforces low-S (BIP-0062), rejecting the malleated high-S twin.
pub fn verify_secp256k1(
    signature: &[u8],
    message: &[u8],
    public_key_sec1: &[u8],
) -> Result<(), CryptoError> {
    if signature.len()
        != crypto_core::contract_constants::secp256k1::SECP256K1_ECDSA_JOSE_SIGNATURE_LEN
    {
        return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_SIGNATURE);
    }

    let pk = super::encoding::parse_public_key(public_key_sec1)?;

    let vk = VerifyingKey::from(pk);

    let sig = parse_low_s(signature)?;

    if vk
        .verify_prehash(Sha256::digest(message).as_ref(), &sig)
        .is_ok()
    {
        Ok(())
    } else {
        Err(crypto_core::CryptoError::PRIMITIVE_INVALID_SIGNATURE)
    }
}

fn parse_low_s(signature: &[u8]) -> Result<Signature, CryptoError> {
    let sig =
        Signature::try_from(signature).map_err(|_| CryptoError::PRIMITIVE_INVALID_SIGNATURE)?;
    // Enforce low-S (BIP 0062): reject the malleated high-S twin so a
    // signature has a single canonical encoding. Signing already
    // normalizes to low-S, so signatures produced by this crate pass; this only
    // rejects the second, equally valid (r, n-s) form that would otherwise
    // let one message carry two distinct verifying signatures.
    if bool::from(sig.s().is_high()) {
        return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_SIGNATURE);
    }

    Ok(sig)
}

#[cfg(kani)]
#[path = "verify/proof_tests.rs"]
mod proof_tests;

include!("../gen/verify.rs");
