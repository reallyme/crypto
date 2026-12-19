// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::{CryptoError, RngOutputKind};
use crypto_csprng::{generate_bytes, OsSecureRandom, SecureRandom};
use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

include!("../gen/keypair.rs");

fn public_from_seed(seed: &[u8; ED25519_SEED_LENGTH]) -> [u8; PUBLIC_KEY_LENGTH] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

fn generate_ed25519_keypair_with_rng(
    rng: &mut impl SecureRandom,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    // Draw the seed through the workspace OS-CSPRNG boundary so entropy
    // failures remain typed instead of panicking inside a userspace RNG.
    let seed = generate_bytes::<ED25519_SEED_LENGTH>(rng, RngOutputKind::Ed25519Seed)?;
    generate_ed25519_keypair_from_seed(seed.as_bytes())
}

#[cfg(test)]
#[path = "keypair_tests.rs"]
mod tests;
