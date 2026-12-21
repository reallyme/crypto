// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::pointer::{
    read_slice, validate_disjoint_input_output_pair, validate_output_len_pair, write_fixed,
    write_len,
};
use crate::signature_status::{sign_status, verify_status};
use crate::status::{CryptoStatus, CRYPTO_BUFFER_TOO_SMALL, CRYPTO_INVALID_KEY, CRYPTO_OK};
use crypto_core::Algorithm;
use reallyme_crypto::operations::CryptoError;

pub(super) unsafe fn sign_der_prehash(
    algorithm: Algorithm,
    expected_secret_len: usize,
    (secret_key, secret_key_len): (*const u8, usize),
    (message, message_len): (*const u8, usize),
    (signature_out, signature_out_len): (*mut u8, usize),
    signature_len_out: *mut usize,
) -> CryptoStatus {
    let len_status = validate_output_len_pair(signature_out, signature_out_len, signature_len_out);
    if len_status != CRYPTO_OK {
        return len_status;
    }
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let secret_key = match unsafe { read_slice(secret_key, secret_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    if secret_key.len() != expected_secret_len {
        return CRYPTO_INVALID_KEY;
    }
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let message = match unsafe { read_slice(message, message_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let signature =
        match reallyme_crypto::operations::signature::sign(algorithm, secret_key, message) {
            Ok(value) => value,
            Err(error) => return sign_status(error),
        };
    if signature_out_len < signature.len() {
        return CRYPTO_BUFFER_TOO_SMALL;
    }
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
    let status = unsafe { write_fixed(signature_out, signature_out_len, &signature) };
    if status != CRYPTO_OK {
        return status;
    }
    // SAFETY: The C caller provides an aligned, writable length slot for this call. write_len validates the
    // slot before writing; the caller retains ownership.
    unsafe { write_len(signature_len_out, signature.len()) }
}

pub(super) unsafe fn verify_der_prehash(
    algorithm: Algorithm,
    compressed_len: usize,
    uncompressed_len: usize,
    (signature, signature_len): (*const u8, usize),
    (message, message_len): (*const u8, usize),
    (public_key, public_key_len): (*const u8, usize),
) -> CryptoStatus {
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let signature = match unsafe { read_slice(signature, signature_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let message = match unsafe { read_slice(message, message_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let public_key = match unsafe { read_slice(public_key, public_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    if public_key.len() != compressed_len && public_key.len() != uncompressed_len {
        return CRYPTO_INVALID_KEY;
    }
    match reallyme_crypto::operations::signature::verify(algorithm, public_key, message, signature)
    {
        Ok(()) => CRYPTO_OK,
        Err(error) => verify_status(error),
    }
}

pub(super) unsafe fn derive_shared_secret(
    algorithm: Algorithm,
    (secret_key, secret_key_len): (*const u8, usize),
    (public_key, public_key_len): (*const u8, usize),
    (shared_secret_out, shared_secret_out_len): (*mut u8, usize),
) -> CryptoStatus {
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let secret_key = match unsafe { read_slice(secret_key, secret_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let public_key = match unsafe { read_slice(public_key, public_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    match reallyme_crypto::operations::key_agreement::derive_shared_secret(
        algorithm, secret_key, public_key,
    ) {
        // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
        // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
        Ok(value) => unsafe { write_fixed(shared_secret_out, shared_secret_out_len, &value) },
        Err(error) => crate::key_agreement_status::key_agreement_status(error),
    }
}

pub(super) unsafe fn convert_public_key(
    convert: fn(&[u8]) -> Result<Vec<u8>, CryptoError>,
    (input, input_len): (*const u8, usize),
    (out, out_len): (*mut u8, usize),
) -> CryptoStatus {
    // Reject overlapping buffers even when malformed key bytes would prevent a write.
    let status = validate_disjoint_input_output_pair(input, input_len, out, out_len);
    if status != CRYPTO_OK {
        return status;
    }
    let public_key =
        // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
        // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
        match unsafe { read_slice(input, input_len) } {
            Ok(value) => value,
            Err(status) => return status,
        };
    match convert(public_key) {
        // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
        // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
        Ok(value) => unsafe { write_fixed(out, out_len, &value) },
        Err(error) => crate::error_status::key_management_status(error),
    }
}

pub(super) unsafe fn normalize_der(
    (signature, signature_len): (*const u8, usize),
    (normalized_out, normalized_out_len): (*mut u8, usize),
    normalized_len_out: *mut usize,
) -> CryptoStatus {
    let len_status =
        validate_output_len_pair(normalized_out, normalized_out_len, normalized_len_out);
    if len_status != CRYPTO_OK {
        return len_status;
    }
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let signature = match unsafe { read_slice(signature, signature_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let normalized =
        match reallyme_crypto::operations::signature::normalize_p256_ecdsa_der_low_s(signature) {
            Ok(value) => value,
            Err(error) => return verify_status(error),
        };
    if normalized_out_len < normalized.len() {
        return CRYPTO_BUFFER_TOO_SMALL;
    }
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
    let status = unsafe { write_fixed(normalized_out, normalized_out_len, &normalized) };
    if status != CRYPTO_OK {
        return status;
    }
    // SAFETY: The C caller provides an aligned, writable length slot for this call. write_len validates the
    // slot before writing; the caller retains ownership.
    unsafe { write_len(normalized_len_out, normalized.len()) }
}

pub(super) unsafe fn normalize_jose(
    (signature, signature_len): (*const u8, usize),
    (normalized_out, normalized_out_len): (*mut u8, usize),
) -> CryptoStatus {
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let signature = match unsafe { read_slice(signature, signature_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let normalized =
        match reallyme_crypto::operations::signature::normalize_p256_ecdsa_jose_low_s(signature) {
            Ok(value) => value,
            Err(error) => return verify_status(error),
        };
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
    unsafe { write_fixed(normalized_out, normalized_out_len, &normalized) }
}
