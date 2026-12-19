// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::error_status::{aead_open_status, aead_seal_status, key_management_status};
use crate::pointer::{read_slice, validate_output_len_pair, write_fixed, write_len};
use crate::status::{
    CryptoStatus, CRYPTO_BUFFER_TOO_SMALL, CRYPTO_INVALID_ARGUMENT, CRYPTO_INVALID_CIPHERTEXT,
    CRYPTO_OK,
};
use crypto_core::{AeadAlgorithm, CryptoError};

pub(super) enum Direction {
    Seal,
    Open,
}

pub(super) struct Suite {
    pub(super) algorithm: AeadAlgorithm,
    pub(super) key_len: usize,
    pub(super) nonce_len: usize,
    pub(super) tag_len: usize,
}

// All pointers are borrowed for this call. The generated C declarations
// provide the suite and direction, never an independently supplied width.
pub(super) unsafe fn process(
    suite: Suite,
    direction: Direction,
    key: (*const u8, usize),
    nonce: (*const u8, usize),
    aad: (*const u8, usize),
    input: (*const u8, usize),
    (output, capacity, length): (*mut u8, usize, *mut usize),
) -> CryptoStatus {
    let status = validate_output_len_pair(output, capacity, length);
    if status != CRYPTO_OK {
        return status;
    }
    // SAFETY: The C caller retains all four initialized input regions,
    // immutable for this call. Each read registers its range before any
    // output may be written. The borrowed slices cannot escape the guard.
    let read = |(ptr, len)| unsafe { read_slice(ptr, len) };
    let key = match read(key) {
        Ok(value) if value.len() == suite.key_len => value,
        Ok(_) => return key_management_status(CryptoError::PRIMITIVE_INVALID_KEY),
        Err(status) => return status,
    };
    let read_nonce = || {
        let bytes = read(nonce)?;
        if bytes.len() != suite.nonce_len {
            return Err(aead_seal_status(CryptoError::PRIMITIVE_INVALID_NONCE));
        }
        Ok(bytes)
    };
    // Preserve the ABI's error precedence on multiply-invalid calls.
    // ChaCha adapters check capacity before reading the nonce.
    let early_nonce = match suite.algorithm {
        AeadAlgorithm::ChaCha20Poly1305 | AeadAlgorithm::XChaCha20Poly1305 => None,
        _ => match read_nonce() {
            Ok(value) => Some(value),
            Err(status) => return status,
        },
    };
    let aad = match read(aad) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let input = match read(input) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let expected = match direction {
        Direction::Seal => input
            .len()
            .checked_add(suite.tag_len)
            .ok_or(CRYPTO_INVALID_ARGUMENT),
        Direction::Open => input
            .len()
            .checked_sub(suite.tag_len)
            .ok_or(CRYPTO_INVALID_CIPHERTEXT),
    };
    match expected {
        Err(status) => return status,
        Ok(size) if capacity < size => return CRYPTO_BUFFER_TOO_SMALL,
        Ok(_) => {}
    }
    let nonce = match early_nonce {
        Some(value) => value,
        None => match read_nonce() {
            Ok(value) => value,
            Err(status) => return status,
        },
    };
    let publish = |value: &[u8]| {
        // SAFETY: The caller owns the writable output and aligned length
        // slot for the duration of this call. The pair was checked above.
        // The write helpers enforce bounds and reject aliases with inputs.
        let status = unsafe { write_fixed(output, capacity, value) };
        if status != CRYPTO_OK {
            return status;
        }
        // SAFETY: The validated length slot remains writable and disjoint.
        unsafe { write_len(length, value.len()) }
    };
    match direction {
        Direction::Seal => {
            match reallyme_crypto::operations::aead::seal(suite.algorithm, key, nonce, aad, input) {
                Ok(ciphertext) => publish(&ciphertext),
                Err(error) => aead_seal_status(error),
            }
        }
        Direction::Open => {
            match reallyme_crypto::operations::aead::open(suite.algorithm, key, nonce, aad, input) {
                Ok(plaintext) => publish(&plaintext),
                Err(error) => aead_open_status(error),
            }
        }
    }
}
