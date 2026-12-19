// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatibility bridges to the canonical schema-defined identities.
//!
//! The protobuf enums are the cross-language contract (Rust, TypeScript,
//! Swift, Kotlin all import them); [`crate::Algorithm`] and its
//! siblings are the runtime dispatch selectors. This module keeps the two
//! in lockstep:
//!
//! * **protobuf → internal** uses [`TryFrom`], because the contract
//!   deliberately declares identifiers that do not map to the operation-agnostic
//!   core key-type enum (for example RSA suites and BIP-340 Schnorr); those
//!   convert to [`Err`] rather than silently mapping to the wrong key shape.
//!   Dedicated operation adapters handle supported suite-specific contracts.
//! * **internal → protobuf** uses per-operation functions whose `match`
//!   arms are **exhaustive over [`crate::Algorithm`]**. Adding a new
//!   internal algorithm without giving it a protobuf identifier is a
//!   *compile error* here, which is what prevents the contract and the
//!   runtime from silently drifting apart.
//!
//! The internal [`Algorithm`] is operation-agnostic
//! (a curve/key type), whereas the protobuf splits by operation, so a key
//! type such as P-256 maps into *both* the signature and key-agreement
//! protobuf enums.

mod identity;
mod policy;

use crate::{AeadAlgorithm as CoreAead, Algorithm, HashAlgorithm as CoreHash};

use crypto_proto::generated::proto::reallyme::crypto::v1::{
    AeadAlgorithm as ProtoAead, CryptoAlgorithmIdentifier, HashAlgorithm as ProtoHash,
    KemAlgorithm, KeyAgreementAlgorithm, SignatureAlgorithm,
};

/// Identity conversion failure uses the canonical schema reason.
pub use crypto_proto::convert::UnsupportedProtoAlgorithm;

// ---------------------------------------------------------------------------
// protobuf -> internal (fallible: suite identifiers may have no core key type)
// ---------------------------------------------------------------------------

impl TryFrom<SignatureAlgorithm> for Algorithm {
    type Error = UnsupportedProtoAlgorithm;

    fn try_from(value: SignatureAlgorithm) -> Result<Self, Self::Error> {
        // Retain the published closed-enum conversion while routing every
        // identity decision through the total generated-message conversion.
        Self::try_from(&CryptoAlgorithmIdentifier {
            algorithm: Some(crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(value.into())),
        })
    }
}

impl TryFrom<KeyAgreementAlgorithm> for Algorithm {
    type Error = UnsupportedProtoAlgorithm;

    fn try_from(value: KeyAgreementAlgorithm) -> Result<Self, Self::Error> {
        // Retain the published closed-enum conversion while routing every
        // identity decision through the total generated-message conversion.
        Self::try_from(&CryptoAlgorithmIdentifier {
            algorithm: Some(crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::KeyAgreement(value.into())),
        })
    }
}

impl TryFrom<KemAlgorithm> for Algorithm {
    type Error = UnsupportedProtoAlgorithm;

    fn try_from(value: KemAlgorithm) -> Result<Self, Self::Error> {
        // Retain the published closed-enum conversion while routing every
        // identity decision through the total generated-message conversion.
        Self::try_from(&CryptoAlgorithmIdentifier {
            algorithm: Some(crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Kem(value.into())),
        })
    }
}

impl TryFrom<ProtoAead> for CoreAead {
    type Error = UnsupportedProtoAlgorithm;

    fn try_from(value: ProtoAead) -> Result<Self, Self::Error> {
        // Retain the published closed-enum conversion while routing every
        // identity decision through the total generated-message conversion.
        Self::try_from(&CryptoAlgorithmIdentifier {
            algorithm: Some(crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Aead(value.into())),
        })
    }
}

impl TryFrom<ProtoHash> for CoreHash {
    type Error = UnsupportedProtoAlgorithm;

    fn try_from(value: ProtoHash) -> Result<Self, Self::Error> {
        // Retain the published closed-enum conversion while routing every
        // identity decision through the total generated-message conversion.
        Self::try_from(&CryptoAlgorithmIdentifier {
            algorithm: Some(crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Hash(value.into())),
        })
    }
}

include!("gen/convert.rs");
