// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! JNI adapters for Rust-owned software P-curve key agreement.
#![allow(unsafe_code)]

//! JNI transport for constant-time Rust-owned P-curve key agreement.

use crypto_core::{Algorithm, CryptoError};
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_algorithm_identifier::Algorithm as ProtoAlgorithm,
    CryptoAlgorithmIdentifier,
};
use jni::objects::{JByteArray, JClass};
use jni::sys::{jbyteArray, jint};
use jni::EnvUnowned;
use reallyme_crypto::operations::key_agreement;
use zeroize::Zeroizing;

use crate::error_status::{key_agreement_status, key_management_status};
use crate::kotlin_protocol_support::{input, pair, run};

fn algorithm(value: jint) -> Result<Algorithm, CryptoError> {
    let identifier = CryptoAlgorithmIdentifier {
        algorithm: Some(ProtoAlgorithm::KeyAgreement(value.into())),
    };
    let algorithm = Algorithm::try_from(&identifier)
        .map_err(|_| CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
    if !matches!(
        algorithm,
        Algorithm::P256 | Algorithm::P384 | Algorithm::P521
    ) {
        return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
    }
    Ok(algorithm)
}

include!("gen/kotlin_key_agreement.rs");

#[cfg(test)]
#[path = "kotlin_key_agreement_tests.rs"]
mod tests;
