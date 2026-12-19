// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};

use crate::{sign_p256_sha256_digest_low_s_der, P256Sha256Digest, P256_SECRET_KEY_LEN};

include!("../gen/sign.rs");

/// Hash `message` once with SHA-256 and produce deterministic low-S DER.
///
/// This is the preferred message-signing boundary. The input is always the
/// original message, never a caller-computed digest. Canonical low-S output
/// prevents the signer from producing the second ECDSA representation of the
/// same signature.
pub fn sign_p256_sha256_message_low_s_der(
    secret_key: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let digest = P256Sha256Digest::new(Sha256::digest(message).into());
    sign_p256_sha256_digest_low_s_der(secret_key, &digest)
}

/// Hash the original message once with SHA-256 and preserve the backend's DER
/// signature, including a possible high S. Use the low-S signer when a protocol
/// requires a canonical signature.
pub fn sign_p256_sha256_message_der(
    secret_key: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    crypto_core::with_sensitive_stack(|| {
        if secret_key.len() != P256_SECRET_KEY_LEN {
            return Err(CryptoError::PRIMITIVE_INVALID_KEY);
        }

        let sk =
            SigningKey::from_slice(secret_key).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;

        let digest = Sha256::digest(message);
        let sig: Signature = sk
            .sign_prehash(&digest)
            .map_err(|_| crypto_core::CryptoError::BACKEND_INTERNAL)?;

        copy_der(&sig)
    })
}
