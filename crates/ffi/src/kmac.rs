// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! C ABI surface for KMAC256 key derivation.
#![allow(unsafe_code)]

use crate::error_status::kdf_status as map_error;
use crate::pointer::{read_slice, validate_derivation_buffers, write_fixed};
use crate::status::{
    CryptoStatus, CRYPTO_INTERNAL_ERROR, CRYPTO_INVALID_ARGUMENT, CRYPTO_INVALID_KEY,
};
use reallyme_crypto::kmac::Kmac256Key;

include!("gen/kmac_widths.rs");

include!("gen/kmac.rs");

unsafe fn derive_kmac(
    (key, key_len): (*const u8, usize),
    (context, context_len): (*const u8, usize),
    (customization, customization_len): (*const u8, usize),
    (output, output_len): (*mut u8, usize),
) -> CryptoStatus {
    if key_len > KMAC256_MAX_KEY_LEN {
        return CRYPTO_INVALID_KEY;
    }
    if output_len == 0
        || output_len > KMAC256_MAX_OUTPUT_LEN
        || context_len > KMAC256_MAX_CONTEXT_LEN
        || customization_len > KMAC256_MAX_CUSTOMIZATION_LEN
    {
        return CRYPTO_INVALID_ARGUMENT;
    }
    if let Err(status) = validate_derivation_buffers(
        &[
            (key, key_len),
            (context, context_len),
            (customization, customization_len),
        ],
        output,
        output_len,
    ) {
        return status;
    }
    // SAFETY: The exported contract requires the key pointer to remain
    // valid and immutable for the duration of this call. The pointer helper
    // validates the pair and registers it for the final alias check.
    let key = match unsafe { read_slice(key, key_len) } {
        Ok(value) => match Kmac256Key::from_slice(value) {
            Ok(key) => key,
            Err(error) => return map_error(error),
        },
        Err(status) => return status,
    };
    // SAFETY: The exported contract covers the context pointer, and the
    // helper rejects invalid pairs before constructing a shared slice.
    let context = match unsafe { read_slice(context, context_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The exported contract covers the customization pointer, and
    // the helper rejects invalid pairs before constructing a shared slice.
    let customization = match unsafe { read_slice(customization, customization_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let derived = match reallyme_crypto::operations::kdf::derive_kmac256(
        &key,
        context,
        customization,
        output_len,
    ) {
        Ok(value) => value,
        Err(_) => return CRYPTO_INVALID_ARGUMENT,
    };
    if derived.len() != output_len {
        return CRYPTO_INTERNAL_ERROR;
    }
    // SAFETY: The output pair was validated above. `write_fixed` rechecks
    // capacity and rejects overlap with the registered key, context, and
    // customization inputs before constructing the mutable output slice.
    unsafe { write_fixed(output, output_len, derived.as_bytes()) }
}
