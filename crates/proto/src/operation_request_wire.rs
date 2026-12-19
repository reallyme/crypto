// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wire helpers for generated operation requests.
//!
//! Keeping binary protobuf and ProtoJSON decoding in this crate prevents the
//! semantic operation contract from growing a parallel wire-format policy.

use crate::generated::proto::reallyme::crypto::v1::CryptoOperationRequest;
use crate::wire::{decode_protobuf, CryptoWireError, MAX_CRYPTO_PROTO_JSON_BYTES};

/// Decodes an untrusted binary `CryptoOperationRequest` under the repository's
/// strict protobuf limits.
pub fn decode_operation_request(bytes: &[u8]) -> Result<CryptoOperationRequest, CryptoWireError> {
    decode_protobuf::<CryptoOperationRequest>(bytes)
}

/// Decodes an untrusted generated ProtoJSON `CryptoOperationRequest` under the
/// repository's request-only ProtoJSON policy.
///
/// The JSON route accepts only operations whose request contains no
/// caller-provided private or symmetric key material, password, shared secret,
/// or PSK. Hash and verification inputs can still be confidential and must not
/// be logged. Secret-bearing operations must use binary protobuf so JSON
/// unescaping cannot create an unmanaged temporary copy of key material.
pub fn decode_operation_request_json(
    bytes: &[u8],
) -> Result<CryptoOperationRequest, CryptoWireError> {
    decode_admitted_json(bytes, decode_reviewed_request)
}

fn decode_admitted_json<R: Default>(
    bytes: &[u8],
    decode: impl FnOnce(&[u8]) -> Result<R, CryptoWireError>,
) -> Result<R, CryptoWireError> {
    // An empty object is the default protobuf request. A present selector
    // must still decode to a populated oneof, including after null handling.
    match enforce_json_operation_policy(bytes)? {
        None => Ok(R::default()),
        Some(admitted) => decode(admitted),
    }
}

fn enforce_json_operation_policy(bytes: &[u8]) -> Result<Option<&[u8]>, CryptoWireError> {
    if bytes.len() > MAX_CRYPTO_PROTO_JSON_BYTES {
        return Err(resource_limit_error());
    }

    let mut cursor = skip_json_whitespace(bytes, 0);
    if bytes.get(cursor) != Some(&b'{') {
        return Err(malformed_json_error());
    }
    cursor = skip_json_whitespace(bytes, cursor + 1);

    if bytes.get(cursor) == Some(&b'}') {
        cursor = skip_json_whitespace(bytes, cursor + 1);
        return if cursor == bytes.len() {
            Ok(None)
        } else {
            Err(malformed_json_error())
        };
    }
    if bytes.get(cursor) != Some(&b'"') {
        return Err(malformed_json_error());
    }

    let key_start = cursor + 1;
    cursor = key_start;
    while let Some(byte) = bytes.get(cursor) {
        match byte {
            b'"' => break,
            // Generated operation selectors are ASCII identifiers. Rejecting
            // escapes avoids allocating or normalizing an attacker-controlled
            // field name before applying the secret policy.
            b'\\' | 0x00..=0x1f => return Err(malformed_json_error()),
            _ => cursor += 1,
        }
    }
    if bytes.get(cursor) != Some(&b'"') {
        return Err(malformed_json_error());
    }

    let policy =
        classify_json_operation(&bytes[key_start..cursor]).ok_or_else(malformed_json_error)?;
    if policy == JsonOperationPolicy::SecretBearing {
        return Err(secret_json_operation_error());
    }

    cursor = skip_json_whitespace(bytes, cursor + 1);
    if bytes.get(cursor) != Some(&b':') {
        return Err(malformed_json_error());
    }
    ensure_single_top_level_member(bytes, cursor + 1)?;
    Ok(Some(bytes))
}

fn ensure_single_top_level_member(bytes: &[u8], mut cursor: usize) -> Result<(), CryptoWireError> {
    let mut nested_depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while let Some(byte) = bytes.get(cursor) {
        if in_string {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'"' {
                in_string = false;
            } else if *byte <= 0x1f {
                return Err(malformed_json_error());
            }
            cursor += 1;
            continue;
        }

        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                nested_depth = nested_depth
                    .checked_add(1)
                    .ok_or_else(malformed_json_error)?;
            }
            b'}' if nested_depth == 0 => {
                cursor = skip_json_whitespace(bytes, cursor + 1);
                return if cursor == bytes.len() {
                    Ok(())
                } else {
                    Err(malformed_json_error())
                };
            }
            b'}' | b']' => {
                nested_depth = nested_depth
                    .checked_sub(1)
                    .ok_or_else(malformed_json_error)?;
            }
            b',' if nested_depth == 0 => return Err(malformed_json_error()),
            _ => {}
        }
        cursor += 1;
    }

    Err(malformed_json_error())
}

include!("generated/json_admission.rs");

fn skip_json_whitespace(bytes: &[u8], mut cursor: usize) -> usize {
    while matches!(bytes.get(cursor), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        cursor += 1;
    }
    cursor
}

const fn malformed_json_error() -> CryptoWireError {
    CryptoWireError::from_native(crate::error_types::CryptoError::PRIMITIVE_MALFORMED_JSON)
}

const fn resource_limit_error() -> CryptoWireError {
    CryptoWireError::from_native(crate::error_types::CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)
}

const fn secret_json_operation_error() -> CryptoWireError {
    CryptoWireError::from_native(crate::error_types::CryptoError::PROVIDER_UNSUPPORTED_BACKEND)
}

#[cfg(kani)]
mod proof_tests;
