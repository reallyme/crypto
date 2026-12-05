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
    pub(super) kty: &'static str,
    pub(super) curve: &'static str,
    pub(super) algorithm: &'static str,
}
pub(super) fn metadata(
    value: EnumValue<KeyAlgorithm>,
    shape: Shape,
) -> Result<Metadata, CryptoError> {
    let (expected_shape, kty, curve, algorithm) = match value.as_known() {
        Some(KeyAlgorithm::KEY_ALGORITHM_P256) => (Shape::Ec, "EC", "P-256", "ES256"),
        Some(KeyAlgorithm::KEY_ALGORITHM_SECP256K1) => (Shape::Ec, "EC", "secp256k1", "ES256K"),
        Some(KeyAlgorithm::KEY_ALGORITHM_ED25519) => (Shape::Okp, "OKP", "Ed25519", "EdDSA"),
        Some(KeyAlgorithm::KEY_ALGORITHM_X25519) => (Shape::Okp, "OKP", "X25519", "ECDH-ES"),
        Some(KeyAlgorithm::KEY_ALGORITHM_ML_DSA_44) => (Shape::Akp, "AKP", "", "ML-DSA-44"),
        Some(KeyAlgorithm::KEY_ALGORITHM_ML_DSA_65) => (Shape::Akp, "AKP", "", "ML-DSA-65"),
        Some(KeyAlgorithm::KEY_ALGORITHM_ML_DSA_87) => (Shape::Akp, "AKP", "", "ML-DSA-87"),
        Some(KeyAlgorithm::KEY_ALGORITHM_ML_KEM_512) => (Shape::Akp, "AKP", "", "ML-KEM-512"),
        Some(KeyAlgorithm::KEY_ALGORITHM_ML_KEM_768) => (Shape::Akp, "AKP", "", "ML-KEM-768"),
        Some(KeyAlgorithm::KEY_ALGORITHM_ML_KEM_1024) => (Shape::Akp, "AKP", "", "ML-KEM-1024"),
        Some(KeyAlgorithm::KEY_ALGORITHM_X_WING_768) => (Shape::Akp, "AKP", "", "X-Wing-768"),
        _ => {
            let algorithm = Algorithm::try_from(&CryptoKeyAlgorithmIdentifier { algorithm: value })
                .map_err(|_| CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
            if algorithm.slh_dsa_sizes().is_none() {
                return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
            }
            (Shape::Akp, "AKP", "", algorithm.as_str())
        }
    };
    if expected_shape != shape {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }
    Ok(Metadata {
        kty,
        curve,
        algorithm,
    })
}
pub(super) fn akp_identity(value: &str) -> Result<KeyAlgorithm, CryptoError> {
    match value {
        "ML-DSA-44" => Ok(KeyAlgorithm::KEY_ALGORITHM_ML_DSA_44),
        "ML-DSA-65" => Ok(KeyAlgorithm::KEY_ALGORITHM_ML_DSA_65),
        "ML-DSA-87" => Ok(KeyAlgorithm::KEY_ALGORITHM_ML_DSA_87),
        "ML-KEM-512" => Ok(KeyAlgorithm::KEY_ALGORITHM_ML_KEM_512),
        "ML-KEM-768" => Ok(KeyAlgorithm::KEY_ALGORITHM_ML_KEM_768),
        "ML-KEM-1024" => Ok(KeyAlgorithm::KEY_ALGORITHM_ML_KEM_1024),
        "X-Wing-768" => Ok(KeyAlgorithm::KEY_ALGORITHM_X_WING_768),
        label => slh_dsa_algorithm(label)
            .map(KeyAlgorithm::from)
            .ok_or(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
    }
}
