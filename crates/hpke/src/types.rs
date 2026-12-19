// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::constants::HPKE_MIN_PSK_LEN;
use crate::error::HpkeError;
use crate::identifiers::HpkeSuite;

/// Validated, non-owning view of high-entropy HPKE pre-shared key material.
///
/// This type deliberately does not implement `Clone`, `Copy`, or formatting
/// traits. It does not own the referenced bytes, so the caller remains
/// responsible for zeroizing the backing storage after the borrow ends.
pub struct HpkePskRef<'a> {
    bytes: &'a [u8],
}

impl<'a> HpkePskRef<'a> {
    /// Validates and borrows high-entropy HPKE PSK bytes.
    pub fn new(bytes: &'a [u8]) -> Result<Self, HpkeError> {
        if bytes.len() < HPKE_MIN_PSK_LEN {
            return Err(HpkeError::PRIMITIVE_INVALID_PARAMETER);
        }
        Ok(Self { bytes })
    }

    /// Borrows the validated PSK bytes.
    pub fn as_slice(&self) -> &[u8] {
        self.bytes
    }
}

/// Validated, non-owning view of an HPKE pre-shared key identifier.
///
/// The identifier is not secret, but keeping it distinct from the PSK prevents
/// accidental argument swaps at protocol boundaries.
pub struct HpkePskIdRef<'a> {
    bytes: &'a [u8],
}

impl<'a> HpkePskIdRef<'a> {
    /// Validates and borrows a non-empty HPKE PSK identifier.
    pub fn new(bytes: &'a [u8]) -> Result<Self, HpkeError> {
        if bytes.is_empty() {
            return Err(HpkeError::PRIMITIVE_INVALID_PARAMETER);
        }
        Ok(Self { bytes })
    }

    /// Borrows the validated PSK identifier bytes.
    pub fn as_slice(&self) -> &[u8] {
        self.bytes
    }
}

include!("gen/types_requests.rs");

impl HpkeSenderExportOutput {
    #[cfg(feature = "backend-native")]
    pub(crate) fn new(encapsulated_key: Vec<u8>, exporter_secret: Zeroizing<Vec<u8>>) -> Self {
        Self {
            encapsulated_key,
            exporter_secret,
        }
    }

    /// Borrows the zeroizing exporter output.
    pub fn exporter_secret(&self) -> &[u8] {
        self.exporter_secret.as_slice()
    }

    /// Transfers the exporter output into a zeroizing owner.
    pub fn into_exporter_secret(mut self) -> Zeroizing<Vec<u8>> {
        core::mem::take(&mut self.exporter_secret)
    }
}

/// HPKE receiver exporter output.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HpkeExporterSecret {
    bytes: Vec<u8>,
}

impl HpkeExporterSecret {
    #[cfg(feature = "backend-native")]
    pub(crate) fn new(mut bytes: Zeroizing<Vec<u8>>) -> Self {
        Self {
            bytes: core::mem::take(&mut *bytes),
        }
    }

    /// Borrows the exporter output.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

include!("gen/keypair_owner.rs");

impl HpkeKeyPair {
    #[cfg(feature = "backend-native")]
    pub(crate) fn new(public_key: Vec<u8>, private_key: HpkePrivateKeyBytes) -> Self {
        Self {
            public_key,
            private_key,
        }
    }

    /// Borrows the zeroizing private key.
    pub fn private_key(&self) -> &[u8] {
        self.private_key.as_slice()
    }

    /// Transfers the private key into its zeroizing owner type.
    pub fn into_private_key(self) -> HpkePrivateKeyBytes {
        self.private_key
    }
}

/// Typed zeroizing owner for an encoded HPKE private key.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HpkePrivateKeyBytes {
    bytes: Vec<u8>,
}

impl HpkePrivateKeyBytes {
    #[cfg(feature = "backend-native")]
    pub(crate) fn copy_from(bytes: &[u8]) -> Result<Self, HpkeError> {
        let mut owner = Self { bytes: Vec::new() };
        owner
            .bytes
            .try_reserve_exact(bytes.len())
            .map_err(|_| HpkeError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
        owner.bytes.extend_from_slice(bytes);
        Ok(owner)
    }

    /// Borrows the private-key bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

impl From<HpkeExporterSecret> for Zeroizing<Vec<u8>> {
    fn from(mut secret: HpkeExporterSecret) -> Self {
        Self::new(core::mem::take(&mut secret.bytes))
    }
}

impl From<HpkePrivateKeyBytes> for Zeroizing<Vec<u8>> {
    fn from(mut key: HpkePrivateKeyBytes) -> Self {
        Self::new(core::mem::take(&mut key.bytes))
    }
}
