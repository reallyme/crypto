// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use zeroize::Zeroizing;

use crate::{P256Sha256Digest, P256_SECRET_KEY_LEN};

include!("../gen/sign_digest.rs");

/// Sign a typed SHA-256 digest with deterministic low-S P-256 ECDSA DER.
///
/// This boundary exists for keystores and protocol engines that own hashing.
/// It signs the digest directly through the backend prehash primitive and
/// never hashes it again. The digest type prevents accidental message input.
pub fn sign_p256_sha256_digest_low_s_der(
    secret_key: &[u8],
    digest: &P256Sha256Digest,
) -> Result<Vec<u8>, CryptoError> {
    crypto_core::with_sensitive_stack(|| {
        let secret_key = copy_secret_key(secret_key)?;
        let signing_key = SigningKey::from_slice(secret_key.as_slice())
            .map_err(|_| crypto_core::CryptoError::PRIMITIVE_INVALID_PRIVATE_KEY)?;
        let signature: Signature = signing_key
            .sign_prehash(digest.as_bytes())
            .map_err(|_| crypto_core::CryptoError::BACKEND_INTERNAL)?;

        // Canonical low-S output prevents the keystore boundary from returning
        // the second, malleated ECDSA representation of the same signature.
        let signature = signature.normalize_s();
        super::sign::copy_der(&signature)
    })
}

fn copy_secret_key(secret_key: &[u8]) -> Result<Zeroizing<[u8; P256_SECRET_KEY_LEN]>, CryptoError> {
    let scalar = <[u8; P256_SECRET_KEY_LEN]>::try_from(secret_key)
        .map_err(|_| crypto_core::CryptoError::PRIMITIVE_INVALID_PRIVATE_KEY)?;
    Ok(Zeroizing::new(scalar))
}
