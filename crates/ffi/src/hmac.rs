// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::error_status::mac_status as status_from_error;
use crate::pointer::{read_slice, write_fixed};
use crate::status::{CryptoStatus, CRYPTO_INVALID_ARGUMENT};
use crypto_core::MacAlgorithm;

include!("gen/hmac.rs");

/// Length in bytes of an HMAC-SHA-256 tag (32).
pub use reallyme_crypto::hmac::HMAC_SHA256_TAG_LENGTH as HMAC_SHA256_TAG_LEN;
/// Length in bytes of an HMAC-SHA-512 tag (64).
pub use reallyme_crypto::hmac::HMAC_SHA512_TAG_LENGTH as HMAC_SHA512_TAG_LEN;

// Both ABI paths must register the key and message before handling the tag.
// Keep their borrows scoped to the operation and its panic guard.
unsafe fn with_inputs(
    suite: u32,
    (key, key_len): (*const u8, usize),
    (message, message_len): (*const u8, usize),
    operation: impl FnOnce(MacAlgorithm, &[u8], &[u8]) -> CryptoStatus,
) -> CryptoStatus {
    let suite = match suite_from_u32(suite) {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The caller owns initialized readable inputs until return.
    // read_slice records each range so tag writes cannot alias either borrow.
    let key = match unsafe { read_slice(key, key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The message has the same lifetime and ownership as the key.
    let message = match unsafe { read_slice(message, message_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    operation(suite, key, message)
}

unsafe fn authenticate(
    suite: u32,
    key: (*const u8, usize),
    message: (*const u8, usize),
    (tag_out, tag_out_len): (*mut u8, usize),
) -> CryptoStatus {
    let write_tag = |suite, key: &[u8], message: &[u8]| {
        let tag = match reallyme_crypto::operations::mac::authenticate(suite, key, message) {
            Ok(value) => value,
            Err(error) => return status_from_error(error),
        };
        // SAFETY: The caller owns this writable region for the call.
        // write_fixed checks capacity and overlap before copying.
        unsafe { write_fixed(tag_out, tag_out_len, &tag) }
    };
    // SAFETY: The ABI forwards caller-owned readable inputs with their lengths.
    unsafe { with_inputs(suite, key, message, write_tag) }
}

unsafe fn verify(
    suite: u32,
    key: (*const u8, usize),
    message: (*const u8, usize),
    (tag, tag_len): (*const u8, usize),
) -> CryptoStatus {
    let check_tag = |suite, key: &[u8], message: &[u8]| {
        // SAFETY: The caller keeps the tag initialized and readable for this
        // call. The checked slice cannot escape the verification operation.
        let tag = match unsafe { read_slice(tag, tag_len) } {
            Ok(value) => value,
            Err(status) => return status,
        };
        match reallyme_crypto::operations::mac::verify(suite, key, message, tag) {
            Ok(()) => crate::status::CRYPTO_OK,
            Err(error) => status_from_error(error),
        }
    };
    // SAFETY: The ABI forwards caller-owned readable inputs with their lengths.
    unsafe { with_inputs(suite, key, message, check_tag) }
}
