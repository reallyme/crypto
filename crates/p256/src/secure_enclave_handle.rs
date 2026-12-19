// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;

/// Secure Enclave handle format:
/// b"SE:" + opaque tag bytes
pub use crypto_core::contract_constants::p256::SE_HANDLE_PREFIX;

/// If `secret` is a Secure Enclave handle, return the unmodified tag bytes.
pub fn decode_se_handle(secret: &[u8]) -> Option<&[u8]> {
    secret.strip_prefix(SE_HANDLE_PREFIX)
}

/// Encode a tag into a Secure Enclave handle.
pub fn encode_se_handle(tag: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let capacity = SE_HANDLE_PREFIX
        .len()
        .checked_add(tag.len())
        .ok_or(CryptoError::PRIMITIVE_INVALID_KEY)?;
    let mut out = Vec::new();
    out.try_reserve_exact(capacity)
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    out.extend_from_slice(SE_HANDLE_PREFIX);
    out.extend_from_slice(tag);
    Ok(out)
}

include!("gen/handle_signatures.rs");
