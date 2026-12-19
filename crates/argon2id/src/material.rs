// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{
    ARGON2ID_DERIVED_KEY_LENGTH, ARGON2ID_SALT_MAX_LENGTH, ARGON2ID_SALT_MIN_LENGTH,
    ARGON2ID_SECRET_MAX_LENGTH,
};
use crate::profile::Argon2Profile;

include!("gen/material.rs");

impl Argon2Secret {
    fn checked(input: &[u8], _profile: Argon2Profile) -> Result<Self, CryptoError> {
        Self::validate(input)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(input.len())
            .map_err(|_| CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
        bytes.extend_from_slice(input);
        Ok(Self { bytes })
    }

    pub(crate) fn validate(input: &[u8]) -> Result<(), CryptoError> {
        if !(crypto_core::contract_constants::argon2id::ARGON2ID_SECRET_MIN_LENGTH
            ..=ARGON2ID_SECRET_MAX_LENGTH)
            .contains(&input.len())
        {
            return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_PASSWORD);
        }

        Ok(())
    }
}

impl Argon2Salt {
    fn checked(input: &[u8], _profile: Argon2Profile) -> Result<Self, CryptoError> {
        Self::validate(input)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(input.len())
            .map_err(|_| CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
        bytes.extend_from_slice(input);
        Ok(Self { bytes })
    }

    pub(crate) fn validate(input: &[u8]) -> Result<(), CryptoError> {
        let length = input.len();
        if !(ARGON2ID_SALT_MIN_LENGTH..=ARGON2ID_SALT_MAX_LENGTH).contains(&length) {
            return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_SALT);
        }

        Ok(())
    }
}

impl Argon2idDerivedKey {
    pub(crate) fn zeroed() -> Self {
        Self {
            bytes: [0u8; ARGON2ID_DERIVED_KEY_LENGTH],
        }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

#[cfg(test)]
#[path = "material_tests.rs"]
mod tests;
