// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wire helpers for the generated operation response contract.

use crate::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_operation_response::Outcome as CryptoOperationOutcome,
    __buffa::oneof::crypto_operation_result::Result as CryptoOperationResultBranch,
    CryptoOperationResponse, CryptoVerificationResult, CryptoVerificationStatus,
};
use crate::wire::{decode_response_message, encode_protobuf_with_limit, CryptoWireError};
use buffa::Enumeration;
use zeroize::Zeroizing;

include!("generated/response_admission.rs");

/// Encodes a generated operation response under the canonical response-size
/// limit shared by every executable adapter.
pub fn encode_operation_response(
    response: &CryptoOperationResponse,
) -> Result<Zeroizing<Vec<u8>>, CryptoWireError> {
    validate_operation_response(response)?;
    encode_protobuf_with_limit(response, MAX_CRYPTO_OPERATION_RESPONSE_BYTES)
}

/// Encodes a response and deterministically falls back to a small structured
/// resource-limit response if the original operation result is oversized.
#[must_use]
pub fn encode_operation_response_or_error(
    response: &CryptoOperationResponse,
) -> Zeroizing<Vec<u8>> {
    match encode_operation_response(response) {
        Ok(encoded) => encoded,
        Err(error) => encode_operation_response_unchecked(&error_response(error)),
    }
}

/// Decodes an untrusted binary `CryptoOperationResponse`.
pub fn decode_operation_response(bytes: &[u8]) -> Result<CryptoOperationResponse, CryptoWireError> {
    let response = decode_response_message(bytes)?;
    validate_operation_response(&response)?;
    Ok(response)
}

fn validate_operation_response(response: &CryptoOperationResponse) -> Result<(), CryptoWireError> {
    match response.outcome.as_ref() {
        Some(CryptoOperationOutcome::Result(result)) => result
            .result
            .as_ref()
            .ok_or_else(CryptoWireError::malformed_protobuf)
            .and_then(validate_result),
        Some(CryptoOperationOutcome::Error(error)) => {
            CryptoWireError::try_from(error.as_ref()).map(|_| ())
        }
        None => Err(CryptoWireError::malformed_protobuf()),
    }
}

fn validate_verification_result(
    verification: &CryptoVerificationResult,
) -> Result<(), CryptoWireError> {
    if !verification.algorithm.is_set() {
        return Err(CryptoWireError::malformed_protobuf());
    }
    match CryptoVerificationStatus::from_i32(verification.status.to_i32()) {
        Some(CryptoVerificationStatus::CRYPTO_VERIFICATION_STATUS_VALID)
        | Some(CryptoVerificationStatus::CRYPTO_VERIFICATION_STATUS_INVALID)
            if !verification.error.is_set() =>
        {
            Ok(())
        }
        Some(CryptoVerificationStatus::CRYPTO_VERIFICATION_STATUS_ERROR) => verification
            .error
            .as_option()
            .ok_or_else(CryptoWireError::malformed_protobuf)
            .and_then(CryptoWireError::try_from)
            .map(|_| ()),
        _ => Err(CryptoWireError::malformed_protobuf()),
    }
}

fn encode_operation_response_unchecked(response: &CryptoOperationResponse) -> Zeroizing<Vec<u8>> {
    // Only the fixed, non-secret error envelope reaches this fallback. It is
    // independent of the original response's requested allocation size.
    use buffa::Message as _;
    Zeroizing::new(response.encode_to_vec())
}

fn error_response(error: CryptoWireError) -> CryptoOperationResponse {
    CryptoOperationResponse {
        outcome: Some(CryptoOperationOutcome::Error(Box::new(error.to_proto()))),
    }
}
