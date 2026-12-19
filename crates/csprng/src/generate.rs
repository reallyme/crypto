// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::{CryptoError, RngOutputKind};
use secrecy::{ExposeSecretMut, SecretBox};
use zeroize::Zeroizing;

use crate::constants::{
    AEAD_NONCE_12_LENGTH, AES_256_GCM_KEY_LENGTH, ARGON2_SALT_16_LENGTH, ARGON2_SALT_32_LENGTH,
    ML_DSA_87_SEED_LENGTH, ML_KEM_1024_SEED_LENGTH,
};
use crate::rng::SecureRandom;
use crate::types::{
    AeadNonce12, Aes256GcmKeyMaterial, Argon2Salt16, Argon2Salt32, MlDsa87Seed, MlKem1024Seed,
    RandomBytes,
};

include!("gen/random_generators.rs");

/// Generates `N` random bytes from the given secure RNG, tagging any error with
/// `kind`. Returns an error if `N` is zero or the RNG fails to provide entropy.
pub fn generate_bytes<const N: usize>(
    rng: &mut impl SecureRandom,
    kind: RngOutputKind,
) -> Result<RandomBytes<N>, CryptoError> {
    kind.validate_length(N)?;
    if N < crypto_core::contract_constants::csprng::RANDOM_BYTES_MIN_LENGTH {
        return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_LENGTH);
    }

    // Keep the source protected on success, failure and unwinding. Moving a
    // Copy array into the returned owner cannot clear this source allocation.
    let mut output = Zeroizing::new([0u8; N]);
    rng.fill_secure(output.as_mut(), kind)?;
    Ok(RandomBytes::from_array(*output, kind))
}

// Fill the final allocation directly. A provider can write a prefix and
// then fail or unwind, so the clearing owner must exist before the call.
fn generate_secret<const N: usize>(
    rng: &mut impl SecureRandom,
    kind: RngOutputKind,
) -> Result<SecretBox<[u8; N]>, CryptoError> {
    kind.validate_length(N)?;
    let mut bytes = SecretBox::new(Box::new([0u8; N]));
    rng.fill_secure(bytes.expose_secret_mut(), kind)?;
    Ok(bytes)
}
