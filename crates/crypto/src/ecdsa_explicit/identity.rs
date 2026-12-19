// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Schema identities do not enable a curve backend or imply a signature suite.

use buffa::EnumValue;
use crypto_proto::convert::UnsupportedProtoAlgorithm;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_algorithm_identifier::Algorithm as Identity, CryptoAlgorithmIdentifier,
    CryptoEcdsaCurveIdentifier, EcdsaCurve as ProtoEcdsaCurve, EcdsaEncoding as ProtoEcdsaEncoding,
    HashAlgorithm,
};

use super::{EcdsaCurve, EcdsaEncoding, EcdsaHash};

include!("../gen/operations/convert_ecdsa_curve.rs");

impl TryFrom<&CryptoAlgorithmIdentifier> for EcdsaHash {
    type Error = UnsupportedProtoAlgorithm;

    fn try_from(identifier: &CryptoAlgorithmIdentifier) -> Result<Self, Self::Error> {
        let Some(Identity::Hash(hash)) = identifier.algorithm.as_ref() else {
            return Err(UnsupportedProtoAlgorithm);
        };
        // Reusing the hash schema must not enable other registered digests.
        Self::try_from(*hash)
    }
}

include!("../gen/operations/convert_ecdsa_hash.rs");
include!("../gen/operations/convert_ecdsa_encoding.rs");
