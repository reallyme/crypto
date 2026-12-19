// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::{CryptoError, MacAlgorithm};
use hmac::{Hmac, KeyInit, Mac};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::types::{HmacKey, HmacTag};

// Finalized output arrays have no clearing destructor of their own. Keep the
// call-site copy guarded independently of optional upstream array features,
// including a future early return while constructing the returned tag owner.
struct FinalizedTagBytes<T: AsMut<[u8]>>(T);

impl<T: AsMut<[u8]>> Zeroize for FinalizedTagBytes<T> {
    fn zeroize(&mut self) {
        self.0.as_mut().zeroize();
    }
}

impl<T: AsMut<[u8]>> Drop for FinalizedTagBytes<T> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<T: AsMut<[u8]>> ZeroizeOnDrop for FinalizedTagBytes<T> {}

include!("../gen/providers.rs");

fn keyed_mac<M: Mac + KeyInit>(key: &HmacKey, message: &[u8]) -> Result<M, CryptoError> {
    let mut mac =
        M::new_from_slice(key.checked_bytes()?).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    mac.update(message);
    Ok(mac)
}

fn authenticate_with<M: Mac + KeyInit>(
    algorithm: MacAlgorithm,
    key: &HmacKey,
    message: &[u8],
) -> Result<HmacTag, CryptoError> {
    let mac = keyed_mac::<M>(key, message)?;
    let bytes = FinalizedTagBytes(mac.finalize().into_bytes());
    HmacTag::from_slice(algorithm, bytes.0.as_ref())
}

fn verify_with<M: Mac + KeyInit>(
    key: &HmacKey,
    message: &[u8],
    expected_tag: &HmacTag,
) -> Result<(), CryptoError> {
    // Keep the comparison inside RustCrypto after checking the full tag width.
    keyed_mac::<M>(key, message)?
        .verify_slice(expected_tag.as_bytes())
        .map_err(|_| CryptoError::PRIMITIVE_VERIFICATION_FAILED)
}

#[cfg(test)]
#[path = "authenticate_output_tests.rs"]
mod output_owner_tests;
