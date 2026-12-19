// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};

include!("../gen/sign.rs");

/// Signs message bytes using secp256k1 ECDSA.
///
/// The public API accepts the original message, hashes it exactly once with
/// SHA-256, and signs that digest with deterministic RFC 6979 ECDSA. Use the
/// prehash trait here deliberately: k256's high-level `Signer` hashes its input
/// as a message, which would otherwise turn this into SHA-256(SHA-256(message)).
/// The returned signature is compact 64-byte `r || s` and normalized to low-S.
fn sign_message(
    secret_key: &[u8; SECP256K1_SECRET_KEY_LEN],
    message: &[u8],
) -> Result<[u8; SECP256K1_ECDSA_JOSE_SIGNATURE_LEN], CryptoError> {
    let sk = SigningKey::from_slice(secret_key).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;

    // Prehash
    let digest = Sha256::digest(message);

    // Sign the digest bytes directly; do not route through high-level `Signer`.
    let sig: Signature = sk
        .sign_prehash(digest.as_ref())
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;

    // Enforce low-S normalization
    let sig = sig.normalize_s();

    Ok(sig.to_bytes().into())
}
