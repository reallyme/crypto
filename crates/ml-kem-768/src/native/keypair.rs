// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{KeyPairResult, SeedBytes};
use crypto_core::CryptoError;
use ml_kem::{
    kem::{Generate, KeyExport},
    ml_kem_768::DecapsulationKey,
    Seed,
};
use zeroize::Zeroizing;

/// Length in bytes of the ML-KEM-768 decapsulation (secret) key seed.
pub use crypto_core::contract_constants::ml_kem_768::ML_KEM_768_SECRET_KEY_LEN;

/// Generate a fresh ML-KEM-768 keypair.
///
/// Returns `(encapsulation_key, secret_seed)`; the secret seed is returned in a
/// zeroizing wrapper so it is wiped when the caller drops it.
pub fn generate_ml_kem_768_keypair() -> KeyPairResult {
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

/// Generate an ML-KEM-768 keypair deterministically from a 64-byte FIPS 203
/// seed (`d || z`).
///
/// This is the derandomized counterpart to [`generate_ml_kem_768_keypair`]: it
/// lets a caller supply its own CSPRNG output for cases that must stay
/// reproducible — deterministic test vectors, or a caller-controlled entropy
/// source. The same 64 seed bytes always yield the same keypair.
///
/// Returns `(encapsulation_key, secret_seed)`; the secret seed is the 64 input
/// bytes, in a zeroizing wrapper. Errors if the seed length is wrong.
pub fn generate_ml_kem_768_keypair_from_seed(seed: &SeedBytes) -> KeyPairResult {
    let ml_seed =
        Zeroizing::new(Seed::try_from(&seed[..]).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?);
    let decapsulation_key = DecapsulationKey::from_seed(*ml_seed);
    let encapsulation_key = decapsulation_key.encapsulation_key();
    Ok((
        super::export_public_key(&encapsulation_key.to_bytes())?,
        super::export_secret_key(seed)?,
    ))
}
