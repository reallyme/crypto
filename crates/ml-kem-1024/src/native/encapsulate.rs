// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::encoding::parse_public_key;
use super::{EncapsulationResult, SharedSecretResult};
use crypto_core::CryptoError;
use ml_kem::{
    kem::Decapsulate,
    ml_kem_1024::{Ciphertext, DecapsulationKey},
    Seed, B32,
};
use zeroize::Zeroizing;

/// Encapsulate a shared secret to an ML-KEM-1024 public key.
///
/// Returns (ciphertext, shared_secret); the shared secret is returned in a
/// zeroizing wrapper so it is wiped when the caller drops it.
pub fn ml_kem_1024_encapsulate(public_key: &[u8]) -> EncapsulationResult {
    encapsulate_with_rng(public_key, &mut getrandom::SysRng)
}

fn encapsulate_with_rng(
    public_key: &[u8],
    rng: &mut impl getrandom::rand_core::TryCryptoRng,
) -> EncapsulationResult {
    encapsulate_with(public_key, |randomness| {
        rng.try_fill_bytes(randomness.as_mut_slice())
            .map_err(|_| CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)
    })
}

// Validate the key before consuming entropy. Both input sources fill the same
// guarded storage, including when the OS returns a partial fill and an error.
fn encapsulate_with(
    public_key: &[u8],
    fill: impl FnOnce(&mut B32) -> Result<(), CryptoError>,
) -> EncapsulationResult {
    let pk = parse_public_key(public_key)?;
    let mut randomness = Zeroizing::new(B32::default());
    fill(&mut randomness)?;
    let output = Zeroizing::new(pk.encapsulate_deterministic(&randomness));
    Ok((
        super::export_ciphertext(&output.0)?,
        super::export_shared_secret(output.1.as_slice())?,
    ))
}

#[cfg(any(kani, feature = "test-vectors"))]
fn encapsulate_derand_impl(public_key: &[u8], randomness: &[u8]) -> EncapsulationResult {
    encapsulate_with(public_key, |target| {
        if randomness.len() != target.len() {
            return Err(CryptoError::PRIMITIVE_INVALID_KEY);
        }
        target.copy_from_slice(randomness);
        Ok(())
    })
}

/// Reproduce a conformance vector with explicit randomness. Reusing the
/// same input for a recipient repeats the shared secret. Production builds
/// obtain fresh randomness through [`ml_kem_1024_encapsulate`].
#[cfg(feature = "test-vectors")]
pub fn ml_kem_1024_encapsulate_derand(public_key: &[u8], randomness: &[u8]) -> EncapsulationResult {
    encapsulate_derand_impl(public_key, randomness)
}

#[cfg(all(kani, not(feature = "test-vectors")))]
pub(crate) fn ml_kem_1024_encapsulate_derand(
    public_key: &[u8],
    randomness: &[u8],
) -> EncapsulationResult {
    encapsulate_derand_impl(public_key, randomness)
}

/// Decapsulate an ML-KEM-1024 ciphertext with the secret key seed.
///
/// Returns the shared secret in a zeroizing wrapper so it is wiped when the
/// caller drops it; errors if the key or ciphertext is malformed.
pub fn ml_kem_1024_decapsulate(ciphertext: &[u8], secret_key: &[u8]) -> SharedSecretResult {
    let secret_seed =
        Zeroizing::new(Seed::try_from(secret_key).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?);
    let sk = DecapsulationKey::from_seed(*secret_seed);
    let ciphertext =
        Ciphertext::try_from(ciphertext).map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;

    let secret = Zeroizing::new(sk.decapsulate(&ciphertext));
    super::export_shared_secret(secret.as_slice())
}

#[cfg(test)]
#[path = "encapsulate_tests.rs"]
mod tests;
