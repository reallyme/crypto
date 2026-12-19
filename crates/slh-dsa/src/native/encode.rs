// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN;
use crypto_core::CryptoError;
use slh_dsa::{Sha2_128s, VerifyingKey};

fn checked_public_key(public_key: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if public_key.len() != SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }
    VerifyingKey::<Sha2_128s>::try_from(public_key)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    let mut encoded = Vec::new();
    encoded
        .try_reserve_exact(public_key.len())
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    encoded.extend_from_slice(public_key);
    Ok(encoded)
}

include!("../gen/encode.rs");
