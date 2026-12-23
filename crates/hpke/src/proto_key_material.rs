// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(all(feature = "proto", feature = "backend-native"))]

//! Existing ordinary HPKE key derivation contracts. Flexible IKM and exact
//! suite-width IKM remain distinct; neither imports live protocol state.

use crate::{CryptoError, HpkeKeyPair, HpkeSuite};
use buffa::MessageField;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_algorithm_identifier::Algorithm, CryptoAlgorithmIdentifier,
    CryptoHpkeDeriveKeyPairRequest, CryptoHpkeExactWidthDeriveKeyPairRequest,
    CryptoHpkePublicKeyDescriptor, HpkeSuiteIdentifier,
};
use zeroize::Zeroize;

include!("gen/proto_key_material_signatures.rs");

/// Reuse the existing flexible-IKM request and existing minimum 32-byte API.
/// Return its native private owner separately from the public descriptor.
pub fn derive_keypair_from_ikm(
    request: &CryptoHpkeDeriveKeyPairRequest,
) -> Result<(HpkeKeyPair, CryptoHpkePublicKeyDescriptor), CryptoError> {
    let suite = algorithm(request.algorithm.as_option())?;
    derive_key_material(
        suite,
        &request.input_key_material,
        crate::derive_keypair_from_ikm,
    )
}

/// Preserve the exact-suite-private-width API, which differs from the existing
/// flexible-IKM executor for such suites as P384, P521, X448 and ML-KEM.
pub fn derive_keypair_exact(
    request: &CryptoHpkeExactWidthDeriveKeyPairRequest,
) -> Result<(HpkeKeyPair, CryptoHpkePublicKeyDescriptor), CryptoError> {
    let suite = HpkeSuite::try_from(
        request
            .suite
            .as_option()
            .ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?,
    )?;
    derive_key_material(suite, &request.input_key_material, crate::derive_keypair)
}

fn derive_key_material(
    suite: HpkeSuite,
    ikm: &[u8],
    operation: fn(HpkeSuite, &[u8]) -> Result<HpkeKeyPair, CryptoError>,
) -> Result<(HpkeKeyPair, CryptoHpkePublicKeyDescriptor), CryptoError> {
    let suite_identifier = HpkeSuiteIdentifier::try_from(suite)?;
    let mut key = operation(suite, ikm)?;
    let mut output = CryptoHpkePublicKeyDescriptor {
        suite: MessageField::some(suite_identifier),
        public_key: Vec::new().into(),
    };
    if output
        .public_key
        .try_reserve_exact(key.public_key.len())
        .is_err()
    {
        key.public_key.zeroize();
        return Err(CryptoError::BACKEND_INTERNAL);
    }
    output.public_key.resize(key.public_key.len(), 0)?;
    output.public_key.copy_from_slice(&key.public_key);
    Ok((key, output))
}
fn algorithm(value: Option<&CryptoAlgorithmIdentifier>) -> Result<HpkeSuite, CryptoError> {
    let value = value.ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    match value.algorithm.as_ref() {
        Some(Algorithm::HpkeSuite(suite)) => HpkeSuite::try_from(suite.as_ref()),
        _ => Err(CryptoError::PRIMITIVE_INVALID_PARAMETER),
    }
}
