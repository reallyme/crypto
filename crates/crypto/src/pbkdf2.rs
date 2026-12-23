// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! PBKDF2 password-based key derivation conforming to RFC 8018.
#![cfg(feature = "pbkdf2")]

//! PBKDF2 facade routes backed by the semantic KDF operation owner.

pub use crypto_pbkdf2::{
    Pbkdf2Iterations, Pbkdf2Output, Pbkdf2Password, Pbkdf2Prf, Pbkdf2Salt, PBKDF2_MAX_ITERATIONS,
    PBKDF2_MAX_OUTPUT_LENGTH, PBKDF2_MAX_PASSWORD_LENGTH, PBKDF2_MAX_SALT_LENGTH,
    PBKDF2_MIN_OUTPUT_LENGTH, PBKDF2_MIN_PASSWORD_LENGTH, PBKDF2_MIN_SALT_LENGTH,
    PBKDF2_MODERN_MIN_ITERATIONS,
};

#[cfg(any(feature = "native", feature = "wasm"))]
pub use crypto_pbkdf2::Pbkdf2Request;

#[cfg(any(feature = "native", feature = "wasm"))]
pub use crate::operations::kdf::derive_pbkdf2;
