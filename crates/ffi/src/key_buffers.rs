// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::pointer::{read_slice, write_fixed};
use crate::status::CryptoStatus;
use reallyme_crypto::operations::OperationError;

// Raw public keys use the same fixed-width representation in both directions.
pub(super) unsafe fn copy_public_key(
    validate: impl FnOnce(&[u8]) -> Result<&[u8], OperationError>,
    (public_key, public_key_len): (*const u8, usize),
    (out, out_len): (*mut u8, usize),
) -> CryptoStatus {
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let public_key = match unsafe { read_slice(public_key, public_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    match validate(public_key) {
        // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
        // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
        Ok(value) => unsafe { write_fixed(out, out_len, value) },
        Err(error) => crate::error_status::key_management_status(error),
    }
}
