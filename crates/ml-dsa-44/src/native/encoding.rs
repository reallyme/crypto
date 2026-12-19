// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// encoding.rs

use crypto_core::CryptoError;

/// Length in bytes of an ML-DSA-44 public key.
pub use crypto_core::contract_constants::ml_dsa_44::ML_DSA_44_PUBLIC_KEY_LEN;
/// Length in bytes of the ML-DSA-44 secret key seed.
pub use crypto_core::contract_constants::ml_dsa_44::ML_DSA_44_SECRET_SEED_LEN;
/// Length in bytes of an ML-DSA-44 signature.
pub use crypto_core::contract_constants::ml_dsa_44::ML_DSA_44_SIGNATURE_LEN;

/// Validate that `pk` has the ML-DSA-44 public-key length, returning it
/// unchanged or [`CryptoError::PRIMITIVE_INVALID_KEY`] otherwise.
pub fn assert_public_key(pk: &[u8]) -> Result<&[u8], CryptoError> {
    if pk.len() == ML_DSA_44_PUBLIC_KEY_LEN {
        Ok(pk)
    } else {
        Err(CryptoError::PRIMITIVE_INVALID_KEY)
    }
}

/// Encode an ML-DSA-44 public key as an owned `Vec` after validating its length.
pub fn encode_public_key(pk: &[u8]) -> Result<Vec<u8>, CryptoError> {
    super::export_public_key(assert_public_key(pk)?)
}

/// Decode an ML-DSA-44 public key as an owned `Vec` after validating its length.
pub fn decode_public_key(pk: &[u8]) -> Result<Vec<u8>, CryptoError> {
    super::export_public_key(assert_public_key(pk)?)
}
