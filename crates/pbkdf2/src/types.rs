// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::constants::{
    PBKDF2_MAX_ITERATIONS, PBKDF2_MAX_PASSWORD_LENGTH, PBKDF2_MAX_SALT_LENGTH,
    PBKDF2_MIN_PASSWORD_LENGTH, PBKDF2_MIN_SALT_LENGTH, PBKDF2_MODERN_MIN_ITERATIONS,
    PBKDF2_STANDARD_MIN_ITERATIONS,
};
#[cfg(any(feature = "native", feature = "wasm"))]
use crate::constants::{PBKDF2_MAX_OUTPUT_LENGTH, PBKDF2_MIN_OUTPUT_LENGTH};

include!("gen/pbkdf2_prf.rs");

include!("gen/inputs.rs");

/// PBKDF2 iteration count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pbkdf2Iterations {
    value: u32,
}

impl Pbkdf2Iterations {
    /// Constructs the standards-level count for fixed interoperability vectors.
    pub fn from_u32_conformance_only(value: u32, _prf: Pbkdf2Prf) -> Result<Self, CryptoError> {
        if !(PBKDF2_STANDARD_MIN_ITERATIONS..=PBKDF2_MAX_ITERATIONS).contains(&value) {
            return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_PARAMETER);
        }
        Ok(Self { value })
    }

    /// Constructs an iteration count for a new public protocol profile.
    ///
    /// The standards-level constructor remains available for conformance
    /// vectors. Public facades use this constructor so a below-policy work
    /// factor cannot be selected accidentally.
    pub fn from_u32_modern(value: u32, _prf: Pbkdf2Prf) -> Result<Self, CryptoError> {
        if !(PBKDF2_MODERN_MIN_ITERATIONS..=PBKDF2_MAX_ITERATIONS).contains(&value) {
            return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_PARAMETER);
        }
        Ok(Self { value })
    }

    /// Returns the raw iteration count.
    pub fn as_u32(self) -> u32 {
        self.value
    }
}

impl core::fmt::Debug for Pbkdf2Output {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Pbkdf2Output(len={})", self.len())
    }
}

#[cfg(any(feature = "native", feature = "wasm"))]
pub(crate) fn validate_output_len(len: usize) -> Result<(), CryptoError> {
    if !(PBKDF2_MIN_OUTPUT_LENGTH..=PBKDF2_MAX_OUTPUT_LENGTH).contains(&len) {
        return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_LENGTH);
    }
    Ok(())
}
