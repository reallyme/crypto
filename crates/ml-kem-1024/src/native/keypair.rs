// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{KeyPairResult, SeedBytes};
use crypto_core::CryptoError;
use ml_kem::{
    kem::{Generate, KeyExport},
    ml_kem_1024::DecapsulationKey,
    Seed,
};
use zeroize::Zeroizing;

/// Length in bytes of the ML-KEM-1024 decapsulation (secret) key seed.
pub use crypto_core::contract_constants::ml_kem_1024::ML_KEM_1024_SECRET_KEY_LEN;

/// Generate a fresh ML-KEM-1024 keypair.
///
/// Returns `(encapsulation_key, secret_seed)`; the secret seed is returned in a
/// zeroizing wrapper so it is wiped when the caller drops it.
pub fn generate_ml_kem_1024_keypair() -> KeyPairResult {
    let decapsulation_key =
        DecapsulationKey::try_generate().map_err(|_| crypto_core::CryptoError::BACKEND_INTERNAL)?;
    let encapsulation_key = decapsulation_key.encapsulation_key();
    // Guard the provider seed before either output allocation can fail.
    let seed = Zeroizing::new(decapsulation_key.to_bytes());
    Ok((
        super::export_public_key(&encapsulation_key.to_bytes())?,
        super::export_secret_key(seed.as_slice())?,
    ))
}

/// Generate an ML-KEM-1024 keypair deterministically from a 64-byte FIPS 203
/// seed (`d || z`).
pub fn generate_ml_kem_1024_keypair_from_seed(seed: &SeedBytes) -> KeyPairResult {
    let ml_seed =
        Zeroizing::new(Seed::try_from(&seed[..]).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?);
    let decapsulation_key = DecapsulationKey::from_seed(*ml_seed);
    let encapsulation_key = decapsulation_key.encapsulation_key();
    Ok((
        super::export_public_key(&encapsulation_key.to_bytes())?,
        super::export_secret_key(seed)?,
    ))
}
