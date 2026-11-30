// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::parameter_set::with_parameter_set;
use crypto_core::{contract_constants::slh_dsa as widths, Algorithm, CryptoError, RngOutputKind};
use crypto_csprng::{generate_bytes, OsSecureRandom, SecureRandom};
use hybrid_array::typenum::Unsigned;
use slh_dsa::signature::Keypair;
use slh_dsa::{ParameterSet, SigningKey};
use zeroize::Zeroizing;

// FIPS 205 serializes the public key as PK.seed || PK.root.
const PUBLIC_KEY_COMPONENT_COUNT: usize = 2;

/// Generate a fresh keypair for an SLH-DSA parameter set.
pub fn generate_keypair(
    algorithm: Algorithm,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    generate_with_rng(algorithm, &mut OsSecureRandom)
}

fn generate_with_rng(
    algorithm: Algorithm,
    rng: &mut impl SecureRandom,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    let sizes = algorithm
        .slh_dsa_sizes()
        .ok_or(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
    match sizes.seed {
        widths::SLH_DSA_SHA2_128S_KEYGEN_SEED_LEN => {
            let kind = if algorithm == Algorithm::SlhDsaSha2_128s {
                RngOutputKind::SlhDsaSha2_128sSeed
            } else {
                RngOutputKind::SlhDsaSeed16
            };
            generate::<{ widths::SLH_DSA_SHA2_128S_KEYGEN_SEED_LEN }>(algorithm, rng, kind)
        }
        widths::SLH_DSA_192_KEYGEN_SEED_LEN => generate::<{ widths::SLH_DSA_192_KEYGEN_SEED_LEN }>(
            algorithm,
            rng,
            RngOutputKind::SlhDsaSeed24,
        ),
        widths::SLH_DSA_256_KEYGEN_SEED_LEN => generate::<{ widths::SLH_DSA_256_KEYGEN_SEED_LEN }>(
            algorithm,
            rng,
            RngOutputKind::SlhDsaSeed32,
        ),
        _ => Err(CryptoError::BACKEND_INTERNAL),
    }
}

fn generate<const N: usize>(
    algorithm: Algorithm,
    rng: &mut impl SecureRandom,
    kind: RngOutputKind,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    // FIPS 205 consumes three independent n-byte strings. Zeroizing owners
    // keep earlier draws protected if a subsequent draw fails.
    let sk_seed = generate_bytes::<N>(rng, kind)?;
    let sk_prf = generate_bytes::<N>(rng, kind)?;
    let pk_seed = generate_bytes::<N>(rng, kind)?;
    derive_keypair(
        algorithm,
        sk_seed.as_bytes(),
        sk_prf.as_bytes(),
        pk_seed.as_bytes(),
    )
}

/// Derive an SLH-DSA keypair from three exact-width FIPS 205 seed components.
pub fn derive_keypair(
    algorithm: Algorithm,
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    with_parameter_set!(algorithm, derive, sk_seed, sk_prf, pk_seed)
}

fn derive<P: ParameterSet>(
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    // RustCrypto's seeded constructor assumes exact widths. Validate against
    // the selected backend type before calling it, independent of the wire table.
    let width = P::VkLen::USIZE / PUBLIC_KEY_COMPONENT_COUNT;
    if sk_seed.len() != width || sk_prf.len() != width || pk_seed.len() != width {
        return Err(CryptoError::PRIMITIVE_INVALID_PRIVATE_KEY);
    }
    let signing_key = SigningKey::<P>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
    let public_key = signing_key.verifying_key().to_vec();
    let secret_key = Zeroizing::new(signing_key.to_vec());
    Ok((public_key, secret_key))
}

/// Generate an SLH-DSA-SHA2-128s keypair.
pub fn generate_slh_dsa_sha2_128s_keypair() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    generate_keypair(Algorithm::SlhDsaSha2_128s)
}

/// Derive an SLH-DSA-SHA2-128s keypair from the three FIPS 205 keygen seeds.
pub fn derive_slh_dsa_sha2_128s_keypair(
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    derive_keypair(Algorithm::SlhDsaSha2_128s, sk_seed, sk_prf, pk_seed)
}

#[cfg(test)]
#[path = "generate_tests.rs"]
mod tests;
