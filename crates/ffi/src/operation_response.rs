// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generated operation-response C ABI entrypoint.
#![allow(unsafe_code)]

//! C ABI wrapper for the generated operation-response lane.

use crate::guard::ffi_guard;
use crate::pointer::{
    read_slice, validate_disjoint_input_len_pair, validate_disjoint_input_output_pair,
    validate_output_len_pair, write_fixed, write_len,
};
use crate::status::{CryptoStatus, CRYPTO_BUFFER_TOO_SMALL, CRYPTO_INVALID_ARGUMENT, CRYPTO_OK};
use reallyme_crypto::operation_contract::{
    process_operation_response, process_operation_response_json,
};
use zeroize::{Zeroize, Zeroizing};

type OperationResponseFunction = fn(&[u8]) -> Zeroizing<Vec<u8>>;

/// # Safety
///
/// Non-empty raw inputs must remain initialized, readable, and immutable
/// for their declared lengths throughout this call. Raw outputs must name
/// live, exclusively writable allocations of their declared lengths and
/// must not alias inputs. Typed length outputs must also be aligned. The
/// caller retains ownership; an active pointer-range scope is required.
unsafe fn process_request(
    request_ptr: *const u8,
    request_len: usize,
    output_ptr: *mut u8,
    output_len: usize,
    len_out: *mut usize,
    process: OperationResponseFunction,
) -> CryptoStatus {
    if validate_output_len_pair(output_ptr, output_len, len_out) != CRYPTO_OK {
        return CRYPTO_INVALID_ARGUMENT;
    }
    if validate_disjoint_input_output_pair(request_ptr, request_len, output_ptr, output_len)
        != CRYPTO_OK
        || validate_disjoint_input_len_pair(request_ptr, request_len, len_out) != CRYPTO_OK
    {
        return CRYPTO_INVALID_ARGUMENT;
    }
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let request = match unsafe { read_slice(request_ptr, request_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let mut result = process(request);
    // SAFETY: The C caller provides an aligned, writable length slot for this call. write_len validates the
    // slot before writing; the caller retains ownership.
    let len_status = unsafe { write_len(len_out, result.len()) };
    if len_status != CRYPTO_OK {
        result.zeroize();
        return len_status;
    }
    if output_len < result.len() {
        result.zeroize();
        return CRYPTO_BUFFER_TOO_SMALL;
    }
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
    let write_status = unsafe { write_fixed(output_ptr, output_len, result.as_slice()) };
    if write_status != CRYPTO_OK {
        result.zeroize();
        return write_status;
    }
    result.zeroize();
    CRYPTO_OK
}

include!("gen/operation_response.rs");
