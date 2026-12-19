// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use zeroize::Zeroizing;

pub(crate) fn reserve(length: usize) -> Result<Vec<u8>, CryptoError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    Ok(bytes)
}

pub(crate) fn copy_public(source: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut bytes = reserve(source.len())?;
    bytes.extend_from_slice(source);
    Ok(bytes)
}

pub(crate) fn copy_secret(source: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut bytes = Zeroizing::new(reserve(source.len())?);
    bytes.extend_from_slice(source);
    Ok(bytes)
}
