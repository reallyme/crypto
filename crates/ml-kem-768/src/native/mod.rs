// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

include!("../gen/provider.rs");

mod encapsulate;
mod encoding;
mod keypair;

#[cfg(feature = "test-vectors")]
pub use encapsulate::ml_kem_768_encapsulate_derand;
pub use encapsulate::{ml_kem_768_decapsulate, ml_kem_768_encapsulate};
pub use encoding::{
    assert_public_key, decode_public_key, encode_public_key, ML_KEM_768_PUBLIC_KEY_LEN,
};
pub use keypair::{
    generate_ml_kem_768_keypair, generate_ml_kem_768_keypair_from_seed, ML_KEM_768_SECRET_KEY_LEN,
};
