// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Identifies native JWK shapes and maps their protobuf key algorithms.

use crate::pq::slh_dsa_algorithm;
use buffa::EnumValue;
use crypto_core::{Algorithm, CryptoError};
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoKeyAlgorithmIdentifier, KeyAlgorithm,
};

#[derive(PartialEq, Eq)]
pub(super) enum Shape {
    Ec,
    Okp,
    Akp,
}
pub(super) struct Metadata {
    pub(super) curve: &'static str,
    pub(super) algorithm: &'static str,
}

include!("../gen/key_identity.rs");

pub(super) fn metadata(
    value: EnumValue<KeyAlgorithm>,
    shape: Shape,
) -> Result<Metadata, CryptoError> {
    let (expected_shape, curve, algorithm) = match value.as_known().and_then(profile) {
        Some(registered) => registered,
        None => {
            let algorithm = Algorithm::try_from(&CryptoKeyAlgorithmIdentifier { algorithm: value })
                .map_err(|_| CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
            if algorithm.slh_dsa_sizes().is_none() {
                return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
            }
            (Shape::Akp, "", algorithm.as_str())
        }
    };
    if expected_shape != shape {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }
    Ok(Metadata { curve, algorithm })
}

pub(super) fn identity(shape: Shape, value: &str) -> Result<KeyAlgorithm, CryptoError> {
    let slh = shape == Shape::Akp;
    selector(shape, value)
        .or_else(|| {
            if slh {
                slh_dsa_algorithm(value).map(KeyAlgorithm::from)
            } else {
                None
            }
        })
        .ok_or(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
}
