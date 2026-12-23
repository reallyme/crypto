// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! C ABI surface for constant-time byte-slice comparison.
#![allow(unsafe_code)]

use crate::guard::ffi_guard;
use crate::pointer::{read_slice, write_i32};
use crate::status::CryptoStatus;

include!("gen/constant_time.rs");

unsafe fn compare(
    (left, left_len): (*const u8, usize),
    (right, right_len): (*const u8, usize),
    equal_out: *mut i32,
) -> CryptoStatus {
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let left = match unsafe { read_slice(left, left_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let right = match unsafe { read_slice(right, right_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let equal = i32::from(reallyme_crypto::operations::constant_time::equal(
        left, right,
    ));
    // SAFETY: The caller owns a separate, aligned slot for the duration of the call.
    // The shared writer checks it against the registered input ranges before use.
    unsafe { write_i32(equal_out, equal) }
}
