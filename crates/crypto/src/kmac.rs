// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! KMAC256 key derivation for protocols using NIST SP 800-108 and SP 800-185.
#![cfg(feature = "kmac")]

//! KMAC facade routes backed by the semantic KDF operation owner.

pub use crypto_kmac::{
    Kmac256Key, Kmac256Output, KMAC256_MAX_CONTEXT_LENGTH, KMAC256_MAX_CUSTOMIZATION_LENGTH,
    KMAC256_MAX_KEY_LENGTH, KMAC256_MAX_OUTPUT_LENGTH, KMAC256_MIN_KEY_LENGTH,
};

#[cfg(any(feature = "native", feature = "wasm"))]
pub use crate::operations::kdf::derive_kmac256;
