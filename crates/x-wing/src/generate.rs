// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use zeroize::{Zeroize, Zeroizing};

use crate::expand::{expand_decapsulation_key, ml_kem_768_public_key};
use crate::random::fill_random;
use crate::suite::{ML_KEM_SECRET_SEED_LEN, X25519_KEY_LEN, X_WING_SECRET_KEY_LEN};

fn compose_public_key(
    ml_kem_public_key: &[u8],
    x25519_public_key: &[u8; X25519_KEY_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let capacity = ml_kem_public_key
        .len()
        .checked_add(x25519_public_key.len())
        .ok_or(crypto_core::CryptoError::BACKEND_INTERNAL)?;
    let mut public_key = crate::buffer::reserve(capacity)?;
    public_key.extend_from_slice(ml_kem_public_key);
    public_key.extend_from_slice(x25519_public_key);
    Ok(public_key)
}

fn generate_keypair_derand(
    secret_key: &[u8],
    ml_kem_public_key_fn: fn(&[u8; ML_KEM_SECRET_SEED_LEN]) -> Result<Vec<u8>, CryptoError>,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    if secret_key.len() != X_WING_SECRET_KEY_LEN {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }

    let expanded = expand_decapsulation_key(secret_key)?;
    let ml_kem_public_key = ml_kem_public_key_fn(&expanded.ml_kem_seed)?;
    let public_key = compose_public_key(&ml_kem_public_key, &expanded.x25519_public_key)?;
    Ok((public_key, crate::buffer::copy_secret(secret_key)?))
}

fn generate_x_wing_pair(
    ml_kem_public_key_fn: fn(&[u8; ML_KEM_SECRET_SEED_LEN]) -> Result<Vec<u8>, CryptoError>,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    let mut secret_key = Zeroizing::new([0u8; X_WING_SECRET_KEY_LEN]);
    fill_random(&mut *secret_key)?;
    let result = generate_keypair_derand(&*secret_key, ml_kem_public_key_fn);
    secret_key.zeroize();
    result
}

include!("gen/generate.rs");
