// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use ml_kem::ml_kem_1024::EncapsulationKey;

/// Length in bytes of an ML-KEM-1024 encapsulation (public) key.
pub use crypto_core::contract_constants::ml_kem_1024::ML_KEM_1024_PUBLIC_KEY_LEN;

/// Validate that `pubkey` is a well-formed ML-KEM-1024 encapsulation key,
/// returning it unchanged or [`CryptoError::PRIMITIVE_INVALID_KEY`] otherwise.
pub fn assert_public_key(pubkey: &[u8]) -> Result<&[u8], CryptoError> {
    parse_public_key(pubkey)?;
    Ok(pubkey)
}

pub(super) fn parse_public_key(pubkey: &[u8]) -> Result<EncapsulationKey, CryptoError> {
    let encoded = <&ml_kem::Key<EncapsulationKey>>::try_from(pubkey)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    parse_encoded_public_key(encoded)
}

fn parse_encoded_public_key(
    encoded: &ml_kem::Key<EncapsulationKey>,
) -> Result<EncapsulationKey, CryptoError> {
    // Import and encapsulation share the provider's FIPS 203 modulus check.
    EncapsulationKey::new(encoded).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)
}

/// Encode an ML-KEM-1024 encapsulation key as an owned `Vec` after validating it.
pub fn encode_public_key(pubkey: &[u8]) -> Result<Vec<u8>, CryptoError> {
    super::export_public_key(assert_public_key(pubkey)?)
}

/// Decode an ML-KEM-1024 encapsulation key as an owned `Vec` after validating it.
pub fn decode_public_key(pubkey: &[u8]) -> Result<Vec<u8>, CryptoError> {
    super::export_public_key(assert_public_key(pubkey)?)
}

#[cfg(kani)]
#[path = "public_key_proof_tests.rs"]
mod proof_tests;
