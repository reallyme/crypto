// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use x448::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{FIELD_PRIME_LE, FIELD_PRIME_PLUS_ONE_LE};
use crate::{X448_PRIVATE_KEY_LEN, X448_PUBLIC_KEY_LEN, X448_SHARED_SECRET_LEN};

include!("gen/material.rs");

impl X448PrivateKey {
    /// Imports a fixed-size scalar by reference without copying it into a
    /// temporary parameter array.
    pub fn from_array_ref(scalar: &[u8; X448_PRIVATE_KEY_LEN]) -> Self {
        Self::import(scalar)
    }

    // Both input forms borrow a fixed array directly into the clearing
    // backend owner. The caller retains ownership of the original bytes.
    fn import(scalar: &[u8; X448_PRIVATE_KEY_LEN]) -> Self {
        Self(StaticSecret::from(*scalar))
    }

    pub(crate) fn backend(&self) -> &StaticSecret {
        &self.0
    }
}

impl Zeroize for X448PrivateKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for X448PrivateKey {}

impl X448PublicKey {
    fn validate(encoded: [u8; X448_PUBLIC_KEY_LEN]) -> Result<Self, CryptoError> {
        // The backend compares low-order encodings before field reduction.
        // Reject their noncanonical aliases as well, preserving RFC 7748
        // acceptance of noncanonical coordinates that remain contributory.
        if encoded == FIELD_PRIME_LE || encoded == FIELD_PRIME_PLUS_ONE_LE {
            return Err(CryptoError::PRIMITIVE_INVALID_KEY);
        }
        PublicKey::from_bytes(&encoded).ok_or(CryptoError::PRIMITIVE_INVALID_KEY)?;
        Ok(Self(encoded))
    }

    pub(crate) fn backend(&self) -> Result<PublicKey, CryptoError> {
        PublicKey::from_bytes(&self.0).ok_or(CryptoError::PRIMITIVE_INVALID_KEY)
    }
}

impl core::fmt::Debug for X448PublicKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("X448PublicKey(<redacted>)")
    }
}

impl From<&X448PrivateKey> for X448PublicKey {
    fn from(private_key: &X448PrivateKey) -> Self {
        let public_key = PublicKey::from(private_key.backend());
        Self(*public_key.as_bytes())
    }
}

#[cfg(kani)]
#[path = "material/proof_tests.rs"]
mod proof_tests;

impl X448SharedSecret {
    pub(crate) fn from_backend(bytes: &[u8; X448_SHARED_SECRET_LEN]) -> Self {
        Self(*bytes)
    }
}

impl Zeroize for X448SharedSecret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for X448SharedSecret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for X448SharedSecret {}
