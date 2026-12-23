// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! C ABI surface for AES-128/192/256-KW key wrapping.
#![allow(unsafe_code)]

use crate::error_status::{unwrap_status as map_unwrap_error, wrap_status as map_wrap_error};
use crate::guard::ffi_guard;
use crate::pointer::{read_slice, validate_output_len_pair, write_fixed, write_len};
use crate::status::{
    CryptoStatus, CRYPTO_BUFFER_TOO_SMALL, CRYPTO_INVALID_CIPHERTEXT, CRYPTO_INVALID_KEY, CRYPTO_OK,
};
use crypto_core::KeyWrapAlgorithm;

include!("gen/aes_kw_widths.rs");

struct AesKwRawBuffers {
    kek: *const u8,
    kek_len: usize,
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_len: usize,
    written_len_out: *mut usize,
}

unsafe fn wrap_impl(
    buffers: AesKwRawBuffers,
    expected_kek_len: usize,
    algorithm: KeyWrapAlgorithm,
) -> CryptoStatus {
    let len_status =
        validate_output_len_pair(buffers.output, buffers.output_len, buffers.written_len_out);
    if len_status != CRYPTO_OK {
        return len_status;
    }
    // SAFETY: The exported boundary requires each input pointer to remain
    // valid and immutable for this call. `read_slice` also registers the
    // range so the later output write fails closed if the caller supplied
    // overlapping storage.
    let kek = match unsafe { read_slice(buffers.kek, buffers.kek_len) } {
        Ok(value) if value.len() == expected_kek_len => value,
        Ok(_) => return CRYPTO_INVALID_KEY,
        Err(status) => return status,
    };
    // SAFETY: The same boundary contract applies to the plaintext input;
    // the pointer helper validates the pair before constructing a slice.
    let key_data = match unsafe { read_slice(buffers.input, buffers.input_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let expected_len = match key_data.len().checked_add(AES_KW_INTEGRITY_LEN) {
        Some(value) => value,
        None => return CRYPTO_INVALID_CIPHERTEXT,
    };
    if buffers.output_len < expected_len {
        return CRYPTO_BUFFER_TOO_SMALL;
    }
    let wrapped = match reallyme_crypto::operations::key_wrap::wrap_key(algorithm, kek, key_data) {
        Ok(value) => value,
        Err(error) => return map_wrap_error(error),
    };
    // SAFETY: `validate_output_len_pair` validated and registered the
    // caller-owned output capacity before any input references were made.
    // `write_fixed` rechecks capacity and rejects overlap with every
    // registered input before constructing the mutable slice.
    let write_status =
        unsafe { write_fixed(buffers.output, buffers.output_len, wrapped.as_bytes()) };
    if write_status != CRYPTO_OK {
        return write_status;
    }
    // SAFETY: The produced-length pointer was validated for alignment,
    // writability, and disjointness from the byte output above. The pointer
    // registry additionally rejects overlap with either caller input.
    unsafe { write_len(buffers.written_len_out, wrapped.len()) }
}

unsafe fn unwrap_impl(
    buffers: AesKwRawBuffers,
    expected_kek_len: usize,
    algorithm: KeyWrapAlgorithm,
) -> CryptoStatus {
    let len_status =
        validate_output_len_pair(buffers.output, buffers.output_len, buffers.written_len_out);
    if len_status != CRYPTO_OK {
        return len_status;
    }
    // SAFETY: The exported boundary requires each input pointer to remain
    // valid and immutable for this call. `read_slice` also registers the
    // range so the later plaintext write cannot alias the KEK.
    let kek = match unsafe { read_slice(buffers.kek, buffers.kek_len) } {
        Ok(value) if value.len() == expected_kek_len => value,
        Ok(_) => return CRYPTO_INVALID_KEY,
        Err(status) => return status,
    };
    // SAFETY: The same boundary contract applies to the wrapped input;
    // the pointer helper validates the pair before constructing a slice.
    let wrapped = match unsafe { read_slice(buffers.input, buffers.input_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let expected_len = match wrapped.len().checked_sub(AES_KW_INTEGRITY_LEN) {
        Some(value) => value,
        None => return CRYPTO_INVALID_CIPHERTEXT,
    };
    if buffers.output_len < expected_len {
        return CRYPTO_BUFFER_TOO_SMALL;
    }
    let key_data = match reallyme_crypto::operations::key_wrap::unwrap_key(algorithm, kek, wrapped)
    {
        Ok(value) => value,
        Err(error) => return map_unwrap_error(error),
    };
    // SAFETY: `validate_output_len_pair` validated and registered the
    // caller-owned output capacity before any input references were made.
    // `write_fixed` rechecks capacity and rejects overlap with every
    // registered input before constructing the mutable slice.
    let write_status =
        unsafe { write_fixed(buffers.output, buffers.output_len, key_data.as_bytes()) };
    if write_status != CRYPTO_OK {
        return write_status;
    }
    // SAFETY: The produced-length pointer was validated for alignment,
    // writability, and disjointness from the byte output above. The pointer
    // registry additionally rejects overlap with either caller input.
    unsafe { write_len(buffers.written_len_out, key_data.len()) }
}

include!("gen/key_wrap.rs");
