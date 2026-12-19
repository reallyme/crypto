// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fuzz the native C ABI boundary: pointer/length/aliasing validation,
//! panic-guard containment, and protobuf/primitive C entry points.

#![no_main]

use crypto_ffi::aes256_gcm::rm_crypto_aes256_gcm_decrypt;
use crypto_ffi::ed25519::rm_crypto_ed25519_decode_public_key;
use crypto_ffi::operation_response::{
    rm_crypto_process_operation_response, rm_crypto_process_operation_response_json,
};
use crypto_ffi::status::CRYPTO_INVALID_ARGUMENT;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut out = [0u8; 4096];
    let mut len_out: usize = 0;

    // SAFETY: `data` is readable for `data.len()`; `out` and `len_out` are
    // disjoint, writable stack allocations for the duration of each call.
    unsafe {
        let _ = rm_crypto_process_operation_response(
            data.as_ptr(),
            data.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut len_out,
        );
        let _ = rm_crypto_process_operation_response_json(
            data.as_ptr(),
            data.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut len_out,
        );

        // Exercise undersized output capacity and null/aliasing rejection.
        let mut small = [0u8; 8];
        let _ = rm_crypto_process_operation_response(
            data.as_ptr(),
            data.len(),
            small.as_mut_ptr(),
            small.len(),
            &mut len_out,
        );

        let mut pk_out = [0u8; 32];
        let _ = rm_crypto_ed25519_decode_public_key(
            data.as_ptr(),
            data.len(),
            pk_out.as_mut_ptr(),
            pk_out.len(),
        );
        // Same-buffer aliasing must fail closed with CRYPTO_INVALID_ARGUMENT.
        if !data.is_empty() {
            let mut aliased = [0u8; 32];
            let copy_len = data.len().min(32);
            aliased[..copy_len].copy_from_slice(&data[..copy_len]);
            let status =
                rm_crypto_ed25519_decode_public_key(aliased.as_ptr(), 32, aliased.as_mut_ptr(), 32);
            if status != CRYPTO_INVALID_ARGUMENT {
                std::process::abort();
            }
        }

        // Exercise AES-256-GCM decrypt C ABI with fuzzed ciphertext/tag.
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 12];
        let aad = b"ffi-fuzz";
        let _ = rm_crypto_aes256_gcm_decrypt(
            key.as_ptr(),
            key.len(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
            data.as_ptr(),
            data.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut len_out,
        );
    }
});
