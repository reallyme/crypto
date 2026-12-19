// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use x448::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::constants::{FIELD_PRIME_LE, FIELD_PRIME_PLUS_ONE_LE};
use crate::{X448_PRIVATE_KEY_LEN, X448_PUBLIC_KEY_LEN, X448_SHARED_SECRET_LEN};

/// An X448 private scalar with zeroize-on-drop ownership.
///
/// ```compile_fail
/// use crypto_x448::X448PrivateKey;
/// fn duplicate(key: X448PrivateKey) { let _ = key.clone(); }
/// ```
/// ```compile_fail
/// use crypto_x448::X448PrivateKey;
/// fn disclose(key: X448PrivateKey) { let _ = format!("{key:?}"); }
/// ```
pub struct X448PrivateKey(StaticSecret);

impl X448PrivateKey {
    /// Imports a fixed-size scalar. X448 clamping is applied by the backend.
    pub fn from_array(mut bytes: [u8; X448_PRIVATE_KEY_LEN]) -> Self {
        // Arrays are Copy: install a clearing owner, then explicitly wipe the
        // input parameter instead of relying on a shadowed binding or move.
        // The remaining copy enters the clearing StaticSecret owner directly.
        let scalar = Zeroizing::new(bytes);
        bytes.zeroize();
        Self(StaticSecret::from(*scalar))
    }

    /// Imports a 56-byte scalar. X448 clamping is applied by the backend.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        // Validate the borrowed source before copying. This leaves no named
        // plain scalar array between the caller's storage and the two clearing
        // owners. Source-level guards do not promise to erase compiler copies.
        let scalar = <&[u8; X448_PRIVATE_KEY_LEN]>::try_from(bytes)
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
        let scalar = Zeroizing::new(*scalar);
        Ok(Self(StaticSecret::from(*scalar)))
    }

    /// Exposes the scalar to protocol adapters that must serialize HPKE keys.
    pub fn as_bytes(&self) -> &[u8; X448_PRIVATE_KEY_LEN] {
        self.0.as_bytes()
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

/// A validated X448 public u-coordinate.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct X448PublicKey([u8; X448_PUBLIC_KEY_LEN]);

impl X448PublicKey {
    /// Imports a public key and rejects low-order points.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let encoded = <[u8; X448_PUBLIC_KEY_LEN]>::try_from(bytes)
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
        // The backend compares low-order encodings before field reduction.
        // Reject their noncanonical aliases as well, preserving RFC 7748
        // acceptance of noncanonical coordinates that remain contributory.
        if encoded == FIELD_PRIME_LE || encoded == FIELD_PRIME_PLUS_ONE_LE {
            return Err(CryptoError::PRIMITIVE_INVALID_KEY);
        }
        PublicKey::from_bytes(&encoded).ok_or(CryptoError::PRIMITIVE_INVALID_KEY)?;
        Ok(Self(encoded))
    }

    /// Returns the RFC 7748 wire representation.
    pub const fn as_bytes(&self) -> &[u8; X448_PUBLIC_KEY_LEN] {
        &self.0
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

/// A raw X448 shared secret with zeroize-on-drop ownership.
pub struct X448SharedSecret([u8; X448_SHARED_SECRET_LEN]);

impl X448SharedSecret {
    pub(crate) fn from_backend(bytes: &[u8; X448_SHARED_SECRET_LEN]) -> Self {
        Self(*bytes)
    }

    /// Borrows the raw secret without copying it.
    pub const fn as_bytes(&self) -> &[u8; X448_SHARED_SECRET_LEN] {
        &self.0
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
