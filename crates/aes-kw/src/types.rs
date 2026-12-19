// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{AES_128_KW_KEK_LENGTH, AES_192_KW_KEK_LENGTH, AES_256_KW_KEK_LENGTH};
#[cfg(any(feature = "native", feature = "wasm"))]
use crate::{
    AES_KW_BLOCK_LENGTH, AES_KW_INTEGRITY_CHECK_LENGTH, AES_KW_MAX_KEY_DATA_LENGTH,
    AES_KW_MIN_KEY_DATA_LENGTH, AES_KW_MIN_WRAPPED_KEY_LENGTH,
};
use crypto_core::CryptoError;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

include!("gen/key_wrap.rs");

impl Zeroize for AesKwKeyData {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

// The owned `Zeroizing<Vec<u8>>` performs the drop-time wipe. Implementing the
// marker explicitly avoids adding a second `Drop` implementation, which lets
// ownership transfers move the protected allocation instead of copying it.
impl ZeroizeOnDrop for AesKwKeyData {}

impl AesKwKeyData {
    #[cfg(any(feature = "native", feature = "wasm"))]
    pub(crate) fn from_zeroizing(bytes: Zeroizing<Vec<u8>>) -> Result<Self, CryptoError> {
        validate_plaintext_len(bytes.len())?;
        Ok(Self { bytes })
    }
}

impl core::fmt::Debug for AesKwKeyData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AesKwKeyData(len={})", self.len())
    }
}

impl AesKwWrappedKey {
    #[cfg(any(feature = "native", feature = "wasm"))]
    pub(crate) fn from_zeroizing(bytes: Zeroizing<Vec<u8>>) -> Result<Self, CryptoError> {
        validate_wrapped_len(bytes.len())?;
        Ok(Self { bytes })
    }
}

impl core::fmt::Debug for AesKwWrappedKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AesKwWrappedKey(len={})", self.len())
    }
}

#[cfg(any(feature = "native", feature = "wasm"))]
pub(crate) fn validate_plaintext_len(len: usize) -> Result<(), CryptoError> {
    if !(AES_KW_MIN_KEY_DATA_LENGTH..=AES_KW_MAX_KEY_DATA_LENGTH).contains(&len)
        || !len.is_multiple_of(AES_KW_BLOCK_LENGTH)
    {
        return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_LENGTH);
    }
    Ok(())
}

#[cfg(any(feature = "native", feature = "wasm"))]
pub(crate) fn validate_wrapped_len(len: usize) -> Result<(), CryptoError> {
    let max_wrapped_len = AES_KW_MAX_KEY_DATA_LENGTH
        .checked_add(AES_KW_INTEGRITY_CHECK_LENGTH)
        .ok_or(crypto_core::CryptoError::PRIMITIVE_INVALID_LENGTH)?;

    if !(AES_KW_MIN_WRAPPED_KEY_LENGTH..=max_wrapped_len).contains(&len)
        || !len.is_multiple_of(AES_KW_BLOCK_LENGTH)
    {
        return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_LENGTH);
    }
    Ok(())
}

#[cfg(all(kani, any(feature = "native", feature = "wasm")))]
#[path = "types/proof_tests.rs"]
mod proof_tests;
