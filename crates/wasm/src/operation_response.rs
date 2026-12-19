// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Single executable operation-response boundary for the WASM package.
//!
//! Operation-specific SDK helpers remain separate from this adapter. Both
//! generated protobuf and generated ProtoJSON requests return a binary
//! `CryptoOperationResponse`, preventing WASM from creating a parallel error or
//! dispatch contract.

use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_operation_response::Outcome as CryptoOperationOutcome,
    CryptoErrorReason, CryptoOperationResponse,
};
use crypto_proto::operation_response_wire::encode_operation_response_or_error;
use crypto_proto::wire::{CryptoWireError, CryptoWireErrorBranch};
use crypto_runtime::operation_contract::{
    process_operation_response as process_operation_response_inner,
    process_operation_response_json as process_operation_response_json_inner,
    MAX_CRYPTO_PROTO_JSON_BYTES, MAX_CRYPTO_PROTO_MESSAGE_BYTES,
};
use js_sys::Uint8Array;
use wasm_bindgen::prelude::wasm_bindgen;
use zeroize::Zeroizing;

include!("gen/operation_response.rs");

enum BoundedInput {
    Bytes(Zeroizing<Vec<u8>>),
    Oversized,
}

impl BoundedInput {
    fn as_slice(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes.as_slice()),
            Self::Oversized => None,
        }
    }
}

fn bounded_request(request: &Uint8Array, maximum: usize) -> BoundedInput {
    let request_len = match usize::try_from(request.length()) {
        Ok(value) => value,
        Err(_) => usize::MAX,
    };
    if request_len <= maximum {
        BoundedInput::Bytes(Zeroizing::new(request.to_vec()))
    } else {
        // Reject oversized JS buffers without copying them or allocating a
        // sentinel request buffer in WASM linear memory.
        BoundedInput::Oversized
    }
}

fn oversized_request_error_response() -> Zeroizing<Vec<u8>> {
    let error = match CryptoWireError::try_new(
        CryptoWireErrorBranch::Primitive,
        CryptoErrorReason::CRYPTO_ERROR_REASON_PRIMITIVE_RESOURCE_LIMIT_EXCEEDED,
    ) {
        Ok(error) => error,
        Err(_) => CryptoWireError::malformed_protobuf(),
    };
    let response = CryptoOperationResponse {
        outcome: Some(CryptoOperationOutcome::Error(Box::new(error.to_proto()))),
    };
    encode_operation_response_or_error(&response)
}

fn process_operation_response_request(request: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
    match request {
        Some(bytes) => process_operation_response_inner(bytes),
        None => oversized_request_error_response(),
    }
}

fn process_operation_response_json_request(request_json: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
    match request_json {
        Some(bytes) => process_operation_response_json_inner(bytes),
        None => oversized_request_error_response(),
    }
}
