// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Length in bytes of an HKDF-SHA384 pseudorandom key.
pub use crypto_core::contract_constants::hkdf::HKDF_SHA384_PRK_LENGTH;

include!("gen/material.rs");

impl core::fmt::Debug for HkdfInfo {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("HkdfInfo(<redacted>)")
    }
}

pub(crate) fn validate_ikm(ikm: &HkdfInputKeyMaterial) -> Result<(), CryptoError> {
    ikm.validate()?;
    if ikm.as_bytes().is_empty() {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }
    Ok(())
}
