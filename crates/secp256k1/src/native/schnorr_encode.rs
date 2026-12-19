// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{BIP340_SCHNORR_PUBLIC_KEY_LEN, SECP256K1_SECRET_KEY_LEN};
use crypto_core::CryptoError;
use k256::schnorr::{SigningKey, VerifyingKey};

/// Derive the BIP-340 x-only public key for a secp256k1 secret scalar.
pub(super) fn derive_public_key(
    secret_key: &[u8],
) -> Result<[u8; BIP340_SCHNORR_PUBLIC_KEY_LEN], CryptoError> {
    if secret_key.len() != SECP256K1_SECRET_KEY_LEN {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }
    let signing_key =
        SigningKey::from_slice(secret_key).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    Ok(signing_key.verifying_key().to_bytes().into())
}

pub(super) fn validate_bip340_public_key(public_key: &[u8]) -> Result<(), CryptoError> {
    if public_key.len() != BIP340_SCHNORR_PUBLIC_KEY_LEN {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }
    VerifyingKey::from_slice(public_key).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    Ok(())
}
