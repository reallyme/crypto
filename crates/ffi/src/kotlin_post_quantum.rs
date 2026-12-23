// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! JNI adapters for Rust-owned post-quantum operations.
#![allow(unsafe_code)]

//! JNI adapters for the Rust-owned post-quantum operations.

use crypto_core::{Algorithm, CryptoError};
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_algorithm_identifier::Algorithm as ProtoAlgorithm,
    CryptoAlgorithmIdentifier,
};
use jni::objects::{JByteArray, JClass};
use jni::sys::{jbyteArray, jint};
use jni::EnvUnowned;
use reallyme_crypto::operations::{kem, signature};
use zeroize::Zeroizing;

use crate::error_status::{
    kem_decapsulation_status, kem_encapsulation_status, key_management_status, sign_status,
    verify_status,
};
use crate::kotlin_protocol_support::{input, pair, run};

fn signature_algorithm(value: jint) -> Result<Algorithm, CryptoError> {
    let identifier = CryptoAlgorithmIdentifier {
        algorithm: Some(ProtoAlgorithm::Signature(value.into())),
    };
    let algorithm = Algorithm::try_from(&identifier)
        .map_err(|_| CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
    if !matches!(
        algorithm,
        Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87
    ) && algorithm.slh_dsa_sizes().is_none()
    {
        return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
    }
    Ok(algorithm)
}

fn kem_algorithm(value: jint) -> Result<Algorithm, CryptoError> {
    let identifier = CryptoAlgorithmIdentifier {
        algorithm: Some(ProtoAlgorithm::Kem(value.into())),
    };
    Algorithm::try_from(&identifier).map_err(|_| CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
}

include!("gen/kotlin_post_quantum.rs");
