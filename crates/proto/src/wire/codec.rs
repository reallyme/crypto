// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{DecodeOptions, Message};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::error::CryptoWireError;
use crate::contract_constants::proto_wire::{
    CRYPTO_PROTO_RECURSION_LIMIT, CRYPTO_PROTO_UNKNOWN_FIELD_LIMIT, MAX_CRYPTO_PROTO_MESSAGE_BYTES,
};
use crate::generated::proto::reallyme::crypto::v1::CryptoOperationResponse;
use crate::operation_response_wire::MAX_CRYPTO_OPERATION_RESPONSE_BYTES;

/// Encodes a generated message directly into bounded clearing storage.
pub fn encode_protobuf<M: Message>(message: &M) -> Result<Zeroizing<Vec<u8>>, CryptoWireError> {
    encode_protobuf_with_limit(message, MAX_CRYPTO_PROTO_MESSAGE_BYTES)
}

pub(crate) fn encode_protobuf_with_limit<M: Message>(
    message: &M,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoWireError> {
    let length = encoded_length(message)?;
    if length > limit {
        return Err(resource_limit());
    }
    let mut encoded = Zeroizing::new(Vec::new());
    encoded
        .try_reserve_exact(length)
        .map_err(|_| resource_limit())?;
    message
        .try_encode(&mut *encoded)
        .map_err(|_| resource_limit())?;
    Ok(encoded)
}

pub(crate) fn encoded_length<M: Message>(message: &M) -> Result<usize, CryptoWireError> {
    let length = message.try_encoded_len().map_err(|_| resource_limit())?;
    usize::try_from(length).map_err(|_| resource_limit())
}

fn resource_limit() -> CryptoWireError {
    CryptoWireError::from_native(crate::error_types::CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)
}

/// Admits an untrusted protobuf message under the crypto wire budgets.
///
/// Use this before passing wire input to a typed operation adapter. The
/// generated types intentionally cannot retain unknown fields for later checks.
pub fn decode_protobuf<M: Message>(bytes: &[u8]) -> Result<M, CryptoWireError> {
    decode_protobuf_with_limit(bytes, MAX_CRYPTO_PROTO_MESSAGE_BYTES)
}

// The response envelope has its own overhead allowance. Keep the generic
// limit override private to this module and the standalone error decoder.
pub(crate) fn decode_response_message(
    bytes: &[u8],
) -> Result<CryptoOperationResponse, CryptoWireError> {
    decode_protobuf_with_limit(bytes, MAX_CRYPTO_OPERATION_RESPONSE_BYTES)
}

pub(super) fn decode_protobuf_with_limit<M: Message>(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<M, CryptoWireError> {
    check_size(bytes, max_bytes)?;
    strict_options(max_bytes)
        .decode_from_slice(bytes)
        .map_err(|_| CryptoWireError::malformed_protobuf())
}

/// Merges bounded, known-field wire data into a clearing protobuf owner.
///
/// A malformed replacement clears the whole destination. A caller must not
/// keep using the old secret or a partially populated request after failure.
pub fn merge_protobuf<M: Message + ZeroizeOnDrop>(
    message: &mut M,
    bytes: &[u8],
) -> Result<(), CryptoWireError> {
    strict_options(MAX_CRYPTO_PROTO_MESSAGE_BYTES)
        .clear_on_merge_error()
        .merge_from_slice(message, bytes)
        .map_err(|_| {
            // Preserve the public distinction between an oversized input
            // and a malformed field within the admitted message size.
            if bytes.len() > MAX_CRYPTO_PROTO_MESSAGE_BYTES {
                resource_limit()
            } else {
                CryptoWireError::malformed_protobuf()
            }
        })
}

fn strict_options(max_bytes: usize) -> DecodeOptions {
    DecodeOptions::new()
        .with_recursion_limit(CRYPTO_PROTO_RECURSION_LIMIT)
        .with_unknown_field_limit(CRYPTO_PROTO_UNKNOWN_FIELD_LIMIT)
        .reject_unknown_fields()
        .with_max_message_size(max_bytes)
}

fn check_size(bytes: &[u8], max_bytes: usize) -> Result<(), CryptoWireError> {
    if bytes.len() > max_bytes {
        return Err(resource_limit());
    }
    Ok(())
}
