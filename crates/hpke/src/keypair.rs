// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "backend-native")]

use hpke::{Kem as HpkeKem, Serializable};
use zeroize::Zeroizing;

use crate::identifiers::HpkeSuite;
use crate::types::{HpkeKeyPair, HpkePrivateKeyBytes};
use crate::validation::{kem_parameters, require_executable_suite};
use crate::CryptoError;

const MIN_INPUT_KEY_MATERIAL_LEN: usize =
    crypto_core::contract_constants::hpke_internal::MIN_INPUT_KEY_MATERIAL_LEN;

include!("gen/keypair_signatures.rs");

/// Generates a fresh HPKE KEM keypair using operating-system randomness.
pub fn keygen(suite: HpkeSuite) -> Result<HpkeKeyPair, CryptoError> {
    require_executable_suite(suite)?;
    let input_length = kem_parameters(suite.kem)?.private_key_len;
    let mut input_key_material = Zeroizing::new(vec![0_u8; input_length]);
    getrandom::fill(input_key_material.as_mut_slice())
        .map_err(|_| CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)?;
    derive_keypair(suite, input_key_material.as_slice())
}

/// Deterministically derives an HPKE KEM keypair from suite-sized input keying
/// material.
pub fn derive_keypair(
    suite: HpkeSuite,
    input_key_material: &[u8],
) -> Result<HpkeKeyPair, CryptoError> {
    require_executable_suite(suite)?;
    if input_key_material.len() != kem_parameters(suite.kem)?.private_key_len {
        return Err(CryptoError::PRIMITIVE_INVALID_LENGTH);
    }

    derive_keypair_from_ikm(suite, input_key_material)
}

/// Deterministically derives an HPKE KEM keypair from input keying material
/// containing at least 32 bytes.
///
/// Each KEM applies its registered HPKE `DeriveKeyPair` procedure to the caller
/// input, including any KEM-specific draft normalization. This is the
/// OpenMLS-friendly entry point for MLS secrets whose length does not match the
/// KEM's serialized private-key length.
///
/// The caller must supply secret IKM with at least 256 bits of entropy. Length
/// alone cannot establish entropy, but rejecting shorter inputs prevents
/// trivially enumerable keypairs even at this primitive boundary.
pub fn derive_keypair_from_ikm(
    suite: HpkeSuite,
    input_key_material: &[u8],
) -> Result<HpkeKeyPair, CryptoError> {
    require_executable_suite(suite)?;
    if input_key_material.len() < MIN_INPUT_KEY_MATERIAL_LEN {
        return Err(CryptoError::PRIMITIVE_INVALID_LENGTH);
    }

    dispatch_kem!(suite.kem, derive_keypair_for, suite, input_key_material)
}

fn derive_keypair_for<Kem>(
    suite: HpkeSuite,
    input_key_material: &[u8],
) -> Result<HpkeKeyPair, CryptoError>
where
    Kem: HpkeKem,
{
    crate::sensitive_stack::with_kem_stack::<Kem, _>(|| {
        let parameters = kem_parameters(suite.kem)?;
        let (private_key, public_key) = Kem::derive_keypair(input_key_material);
        let mut public = Vec::new();
        encode_key(&public_key, parameters.public_key_len, &mut public)?;
        // The provider writes directly into the clearing allocation. No
        // serialized private key needs to travel through a stack array.
        let mut private = Zeroizing::new(Vec::new());
        encode_key(&private_key, parameters.private_key_len, &mut private)?;
        Ok(HpkeKeyPair::new(public, HpkePrivateKeyBytes::new(private)))
    })
}

fn encode_key<T: Serializable>(
    key: &T,
    expected: usize,
    output: &mut Vec<u8>,
) -> Result<(), CryptoError> {
    // write_exact requires its destination to match the provider's size.
    if expected != T::size() || !output.is_empty() {
        return Err(CryptoError::BACKEND_INTERNAL);
    }
    output
        .try_reserve_exact(expected)
        .map_err(|_| CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
    output.resize(expected, 0);
    key.write_exact(output.as_mut_slice());
    Ok(())
}

#[cfg(test)]
#[path = "keypair_tests.rs"]
mod tests;
