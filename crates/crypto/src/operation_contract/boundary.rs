// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Public operation-contract entrypoints for encoded `CryptoOperationRequest`
//! values.

use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoOperationRequest, CryptoOperationResponse,
};
use crypto_proto::operation_request_wire::{
    decode_operation_request, decode_operation_request_json,
};
use crypto_proto::operation_response_wire::encode_operation_response_or_error;
use crypto_proto::wire::CryptoWireError;
use zeroize::Zeroizing;

use super::error::error_response;
use super::request::process_operation_request;

#[cfg(all(kani, feature = "native", feature = "aes", feature = "hpke-api"))]
#[path = "boundary/proof_tests.rs"]
mod proof_tests;

#[cfg(all(
    kani,
    feature = "native",
    feature = "ed25519",
    not(any(
        feature = "aes",
        feature = "aes-gcm-siv",
        feature = "chacha20-poly1305"
    ))
))]
#[path = "boundary/restricted_dispatch_proof_tests.rs"]
mod restricted_dispatch_proofs;

include!("../gen/response_signatures.rs");

/// Execute a binary generated-protobuf crypto operation request and return the
/// generated operation response contract.
#[must_use]
pub fn process_operation_response(request_bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    encode_operation_response_or_error(&process_operation_response_output(request_bytes))
}

/// Execute a binary generated-protobuf request and retain the generated message.
#[must_use]
pub fn process_operation_response_output(request_bytes: &[u8]) -> CryptoOperationResponse {
    process_decoded_request(decode_operation_request(request_bytes))
}

/// Execute a permitted non-secret generated ProtoJSON crypto request and return
/// one binary generated operation response.
#[must_use]
pub fn process_operation_response_json(request_json: &[u8]) -> Zeroizing<Vec<u8>> {
    encode_operation_response_or_error(&process_operation_response_json_output(request_json))
}

/// Execute a permitted non-secret generated ProtoJSON request and retain the
/// generated message. Secret-bearing selectors fail before value decoding.
#[must_use]
pub fn process_operation_response_json_output(request_json: &[u8]) -> CryptoOperationResponse {
    process_decoded_request(decode_operation_request_json(request_json))
}

/// Encode the canonical resource-limit error response for an oversized request
/// without allocating a sentinel request buffer at foreign boundaries.
#[must_use]
pub fn oversized_request_error_response() -> Zeroizing<Vec<u8>> {
    encode_operation_response_or_error(
        &error_response(super::wire_error::resource_limit_exceeded()),
    )
}

// Both wire decoders return the same generated request. Keeping this boundary
// shared makes their typed decoding failures map to one response contract.
fn process_decoded_request(
    decoded: Result<CryptoOperationRequest, CryptoWireError>,
) -> CryptoOperationResponse {
    match decoded {
        Ok(request) => process_operation_request(request),
        Err(error) => error_response(error),
    }
}
