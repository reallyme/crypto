// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(any(feature = "ecdsa-explicit", feature = "ed448"))]

use crypto_core::CryptoError;
use secrecy::{ExposeSecretMut, SecretSlice};
use zeroize::Zeroizing;

pub(super) fn secret_copy(bytes: &[u8]) -> Result<SecretSlice<u8>, CryptoError> {
    let mut storage = Zeroizing::new(Vec::new());
    storage
        .try_reserve_exact(bytes.len())
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    storage.resize(bytes.len(), 0);
    if storage.capacity() != bytes.len() {
        return Err(CryptoError::BACKEND_INTERNAL);
    }
    // Allocate and box while the buffer still contains zeros, then install the
    // secrecy owner before copying any private or shared-secret material.
    let mut owner = SecretSlice::from(core::mem::take(&mut *storage));
    owner.expose_secret_mut().copy_from_slice(bytes);
    Ok(owner)
}
