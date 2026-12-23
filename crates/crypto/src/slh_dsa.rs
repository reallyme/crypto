// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SLH-DSA-SHA2-128s (FIPS 205) hash-based post-quantum signatures.
#![cfg(feature = "slh-dsa")]

//! SLH-DSA-SHA2-128s root facade routed through the signature operation layer.

use crypto_core::{Algorithm, CryptoError};
use zeroize::Zeroizing;

const SLH_DSA_KEYGEN_SEED_PART_COUNT: usize =
    crypto_core::contract_constants::slh_dsa::SLH_DSA_KEYGEN_SEED_PART_COUNT;

pub use crypto_slh_dsa::{
    SLH_DSA_SHA2_128S_KEYGEN_SEED_LEN, SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN,
    SLH_DSA_SHA2_128S_SECRET_KEY_LEN, SLH_DSA_SHA2_128S_SIGNATURE_LEN,
};

#[cfg(any(feature = "native", feature = "wasm"))]
pub use crypto_slh_dsa::{
    decode_slh_dsa_sha2_128s_public_key, encode_slh_dsa_sha2_128s_public_key,
};

include!("gen/slh_facade.rs");
