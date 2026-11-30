// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{contract_constants::slh_dsa, Algorithm};

/// Exact byte widths for a pure FIPS 205 parameter set.
#[derive(Clone, Copy)]
pub struct SlhDsaSizes {
    /// Width of each of the three key-generation seeds.
    pub seed: usize,
    /// Width of the raw public key.
    pub public_key: usize,
    /// Width of the raw private key.
    pub secret_key: usize,
    /// Width of the detached signature.
    pub signature: usize,
}

impl Algorithm {
    /// Returns the FIPS 205 byte widths when this algorithm is an SLH-DSA parameter set.
    pub const fn slh_dsa_sizes(self) -> Option<SlhDsaSizes> {
        let (seed, public_key, secret_key, signature) = match self {
            Self::SlhDsaSha2_128s | Self::SlhDsaShake128s => (
                slh_dsa::SLH_DSA_SHA2_128S_KEYGEN_SEED_LEN,
                slh_dsa::SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN,
                slh_dsa::SLH_DSA_SHA2_128S_SECRET_KEY_LEN,
                slh_dsa::SLH_DSA_SHA2_128S_SIGNATURE_LEN,
            ),
            Self::SlhDsaSha2_128f | Self::SlhDsaShake128f => (
                slh_dsa::SLH_DSA_SHA2_128S_KEYGEN_SEED_LEN,
                slh_dsa::SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN,
                slh_dsa::SLH_DSA_SHA2_128S_SECRET_KEY_LEN,
                slh_dsa::SLH_DSA_128F_SIGNATURE_LEN,
            ),
            Self::SlhDsaSha2_192s | Self::SlhDsaShake192s => (
                slh_dsa::SLH_DSA_192_KEYGEN_SEED_LEN,
                slh_dsa::SLH_DSA_192_PUBLIC_KEY_LEN,
                slh_dsa::SLH_DSA_192_SECRET_KEY_LEN,
                slh_dsa::SLH_DSA_192S_SIGNATURE_LEN,
            ),
            Self::SlhDsaSha2_192f | Self::SlhDsaShake192f => (
                slh_dsa::SLH_DSA_192_KEYGEN_SEED_LEN,
                slh_dsa::SLH_DSA_192_PUBLIC_KEY_LEN,
                slh_dsa::SLH_DSA_192_SECRET_KEY_LEN,
                slh_dsa::SLH_DSA_192F_SIGNATURE_LEN,
            ),
            Self::SlhDsaSha2_256s | Self::SlhDsaShake256s => (
                slh_dsa::SLH_DSA_256_KEYGEN_SEED_LEN,
                slh_dsa::SLH_DSA_256_PUBLIC_KEY_LEN,
                slh_dsa::SLH_DSA_256_SECRET_KEY_LEN,
                slh_dsa::SLH_DSA_256S_SIGNATURE_LEN,
            ),
            Self::SlhDsaSha2_256f | Self::SlhDsaShake256f => (
                slh_dsa::SLH_DSA_256_KEYGEN_SEED_LEN,
                slh_dsa::SLH_DSA_256_PUBLIC_KEY_LEN,
                slh_dsa::SLH_DSA_256_SECRET_KEY_LEN,
                slh_dsa::SLH_DSA_256F_SIGNATURE_LEN,
            ),
            _ => return None,
        };
        Some(SlhDsaSizes {
            seed,
            public_key,
            secret_key,
            signature,
        })
    }
}
