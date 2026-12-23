// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(all(
    any(feature = "native", feature = "wasm"),
    feature = "dispatch",
    any(
        feature = "ml-kem-512",
        feature = "ml-kem-768",
        feature = "ml-kem-1024",
        feature = "x-wing"
    )
))]

//! KEM-specific generated algorithm mapping.

use buffa::{EnumValue, MessageField, ProtoBox};
use crypto_core::Algorithm;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_algorithm_identifier::Algorithm as ProtoAlgorithmBranch,
    CryptoAlgorithmIdentifier, CryptoKemEncapsulation, KemAlgorithm,
};
use crypto_proto::wire::CryptoWireError;

use super::identifier::{algorithm_branch, native_identity};
use super::wire_error::invalid_parameter;

pub(super) fn kem_algorithm(
    identifier: &MessageField<CryptoAlgorithmIdentifier, impl ProtoBox<CryptoAlgorithmIdentifier>>,
) -> Result<Algorithm, CryptoWireError> {
    match algorithm_branch(identifier)? {
        ProtoAlgorithmBranch::Kem(_) => native_identity(identifier),
        _ => Err(invalid_parameter()),
    }
}

pub(super) fn kem_identifier(algorithm: KemAlgorithm) -> CryptoAlgorithmIdentifier {
    CryptoAlgorithmIdentifier {
        algorithm: Some(ProtoAlgorithmBranch::Kem(EnumValue::from(algorithm))),
    }
}

// Randomized and explicit-coins operations share the same result contract.
// Transfer both allocations so the shared secret never needs a second buffer.
impl crate::operations::kem::KemEncapsulation {
    pub(crate) fn into_proto(self, algorithm: KemAlgorithm) -> CryptoKemEncapsulation {
        CryptoKemEncapsulation {
            algorithm: MessageField::some(kem_identifier(algorithm)),
            ciphertext: self.ciphertext.into(),
            shared_secret: self.shared_secret.into(),
        }
    }
}
