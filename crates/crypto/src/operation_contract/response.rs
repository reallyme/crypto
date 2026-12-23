// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(all(
    any(feature = "native", feature = "wasm"),
    any(
        feature = "sha2",
        feature = "sha3",
        feature = "aes",
        feature = "aes-gcm-siv",
        feature = "chacha20-poly1305",
        feature = "hmac",
        feature = "aes-kw",
        feature = "kmac",
        feature = "hkdf",
        feature = "argon2id",
        feature = "pbkdf2",
        feature = "concat-kdf",
        feature = "hpke-api",
        feature = "ed25519",
        feature = "p256",
        feature = "p384",
        feature = "p521",
        feature = "rsa",
        feature = "secp256k1",
        feature = "x25519",
        feature = "ml-dsa-44",
        feature = "ml-dsa-65",
        feature = "ml-dsa-87",
        feature = "ml-kem-512",
        feature = "ml-kem-768",
        feature = "ml-kem-1024",
        feature = "slh-dsa",
        feature = "x-wing"
    )
))]

//! Generated response construction after semantic execution.

use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_operation_response::Outcome as CryptoOperationOutcome,
    __buffa::oneof::crypto_operation_result::Result as CryptoOperationResultBranch,
    CryptoOperationResponse, CryptoOperationResult,
};

use super::error::error_response;

pub(super) fn response_from_result<R>(
    result: Result<R, crypto_proto::wire::CryptoWireError>,
    wrap: fn(Box<R>) -> CryptoOperationResultBranch,
) -> CryptoOperationResponse {
    match result {
        Ok(result) => result_response(wrap(Box::new(result))),
        Err(error) => error_response(error),
    }
}

pub(crate) fn result_response(result: CryptoOperationResultBranch) -> CryptoOperationResponse {
    CryptoOperationResponse {
        outcome: Some(CryptoOperationOutcome::Result(Box::new(
            CryptoOperationResult {
                result: Some(result),
            },
        ))),
    }
}
