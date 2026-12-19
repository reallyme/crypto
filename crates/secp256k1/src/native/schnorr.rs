// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    BIP340_SCHNORR_AUX_RAND_LEN, BIP340_SCHNORR_MESSAGE_LEN, BIP340_SCHNORR_PUBLIC_KEY_LEN,
    BIP340_SCHNORR_SIGNATURE_LEN, SECP256K1_SECRET_KEY_LEN,
};
use crypto_core::CryptoError;
use k256::schnorr::signature::hazmat::PrehashVerifier;
use k256::schnorr::{Signature, SigningKey};

include!("../gen/schnorr.rs");

fn sign_schnorr(
    secret_key: &[u8; SECP256K1_SECRET_KEY_LEN],
    message: &[u8; BIP340_SCHNORR_MESSAGE_LEN],
    randomness: &[u8; BIP340_SCHNORR_AUX_RAND_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let key = SigningKey::from_slice(secret_key).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    let signature = key
        .sign_raw(message, randomness)
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(BIP340_SCHNORR_SIGNATURE_LEN)
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    output.extend_from_slice(&signature.to_bytes());
    Ok(output)
}

fn verify_schnorr(
    signature: &[u8; BIP340_SCHNORR_SIGNATURE_LEN],
    message: &[u8; BIP340_SCHNORR_MESSAGE_LEN],
    public_key: &[u8; BIP340_SCHNORR_PUBLIC_KEY_LEN],
) -> Result<(), CryptoError> {
    // Keep malformed key errors distinct from a signature mismatch.
    let key = super::schnorr_encode::parse_bip340_public_key(public_key)?;
    let signature =
        Signature::from_slice(signature).map_err(|_| CryptoError::PRIMITIVE_INVALID_SIGNATURE)?;
    key.verify_prehash(message, &signature)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_SIGNATURE)
}
