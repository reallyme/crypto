// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ML-KEM-512 (FIPS 203) post-quantum key encapsulation.

#[cfg(any(feature = "native", feature = "wasm"))]
mod native;

#[cfg(all(feature = "test-vectors", any(feature = "native", feature = "wasm")))]
pub use native::ml_kem_512_encapsulate_derand;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use native::{
    assert_public_key, decode_public_key, encode_public_key, generate_ml_kem_512_keypair,
    generate_ml_kem_512_keypair_from_seed, ml_kem_512_decapsulate, ml_kem_512_encapsulate,
    ML_KEM_512_PUBLIC_KEY_LEN, ML_KEM_512_SECRET_KEY_LEN,
};
