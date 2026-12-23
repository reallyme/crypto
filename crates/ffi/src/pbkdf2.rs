// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! C ABI surface for PBKDF2-HMAC-SHA-256/SHA-512 derivation.
#![allow(unsafe_code)]

use crate::error_status::kdf_status as map_error;
use crate::pointer::{read_slice, validate_derivation_buffers, write_fixed};
use crate::status::{CryptoStatus, CRYPTO_INVALID_ARGUMENT};
use reallyme_crypto::pbkdf2::Pbkdf2Prf;

include!("gen/pbkdf2_widths.rs");

include!("gen/pbkdf2.rs");

/// # Safety
///
/// Non-empty raw inputs must remain initialized, readable, and immutable
/// for their declared lengths throughout this call. Raw outputs must name
/// live, exclusively writable allocations of their declared lengths and
/// must not alias inputs. Typed length outputs must also be aligned. The
/// caller retains ownership; an active pointer-range scope is required.
unsafe fn derive_pbkdf2(
    prf: Pbkdf2Prf,
    (password, password_len): (*const u8, usize),
    (salt, salt_len): (*const u8, usize),
    iterations: u32,
    (output, output_len): (*mut u8, usize),
) -> CryptoStatus {
    if !(PBKDF2_OUTPUT_MIN_LEN..=PBKDF2_OUTPUT_MAX_LEN).contains(&output_len) {
        return CRYPTO_INVALID_ARGUMENT;
    }
    if let Err(status) = validate_derivation_buffers(
        &[(password, password_len), (salt, salt_len)],
        output,
        output_len,
    ) {
        return status;
    }
    // SAFETY: The exported entry point requires the password allocation to
    // remain valid and immutable for this call. The pointer helper validates
    // the pair and registers the input range for the later alias check.
    let password = match unsafe { read_slice(password, password_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The exported entry point applies the same lifetime and
    // immutability contract to the salt allocation.
    let salt = match unsafe { read_slice(salt, salt_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };

    let derived = match reallyme_crypto::operations::kdf::derive_pbkdf2_from_raw(
        prf, password, salt, iterations, output_len,
    ) {
        Ok(value) => value,
        Err(error) => return map_error(error),
    };

    // SAFETY: The caller-owned output is required to be writable for its
    // declared length. `write_fixed` validates capacity and rejects overlap
    // with the registered password and salt inputs before constructing a
    // mutable slice.
    unsafe { write_fixed(output, output_len, derived.as_bytes()) }
}
