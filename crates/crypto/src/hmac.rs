// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! HMAC authentication tags over SHA-256, SHA-384, and SHA-512.
#![cfg(feature = "hmac")]

//! HMAC facade routes backed by the semantic MAC operation owner.

#[cfg(any(feature = "native", feature = "wasm"))]
use crypto_core::{CryptoError, MacAlgorithm};

pub use crypto_hmac::{
    HmacKey, HmacTag, HMAC_MAX_KEY_LENGTH, HMAC_SHA256_TAG_LENGTH, HMAC_SHA384_TAG_LENGTH,
    HMAC_SHA512_TAG_LENGTH,
};

#[cfg(any(feature = "native", feature = "wasm"))]
include!("gen/hmac_facade.rs");
