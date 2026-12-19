// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{KeyPairResult, SeedBytes};
use crypto_core::CryptoError;
use ml_dsa::{Generate, KeyExport, Keypair, MlDsa65, Seed, SigningKey};
use zeroize::Zeroizing;

/// Generate an ML-DSA-65 keypair.
///
/// Public key: 1952 bytes
/// Secret key: 32-byte FIPS seed form, in a zeroizing wrapper so it is
/// wiped when the caller drops it
pub fn generate_ml_dsa_65_keypair() -> KeyPairResult {
    let signing_key = SigningKey::<MlDsa65>::try_generate()
        .map_err(|_| crypto_core::CryptoError::BACKEND_INTERNAL)?;
    let verifying_key = signing_key.verifying_key();

    // Guard the provider seed before either output allocation can fail.
    let seed = Zeroizing::new(signing_key.to_bytes());
    Ok((
        super::export_public_key(&verifying_key.to_bytes())?,
        super::export_secret_key(seed.as_slice())?,
    ))
}

/// Generate an ML-DSA-65 keypair deterministically from a 32-byte FIPS 204 seed.
pub fn generate_ml_dsa_65_keypair_from_seed(seed: &SeedBytes) -> KeyPairResult {
    let ml_seed =
        Zeroizing::new(Seed::try_from(&seed[..]).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?);
    let signing_key = SigningKey::<MlDsa65>::from_seed(&ml_seed);
    let verifying_key = signing_key.verifying_key();
    Ok((
        super::export_public_key(&verifying_key.to_bytes())?,
        super::export_secret_key(seed)?,
    ))
}
