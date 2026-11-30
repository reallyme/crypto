// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{LEGACY_SUITE, SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN};
use crate::guard::ffi_guard;
use crate::pointer::{read_slice, write_fixed};
use crate::signature_status::verify_status;
use crate::status::{
    CryptoStatus, CRYPTO_INTERNAL_ERROR, CRYPTO_INVALID_KEY, CRYPTO_INVALID_SIGNATURE, CRYPTO_OK,
};
use crypto_core::{convert::slh_dsa_algorithm_from_proto, CryptoError};
use reallyme_crypto::operations::key_encoding;

/// Validates and copies an SLH-DSA-SHA2-128s public key.
///
/// # Safety
///
/// `public_key` must be valid for `public_key_len` bytes and `out` must point
/// to at least 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn rm_crypto_slh_dsa_sha2_128s_encode_public_key(
    public_key: *const u8,
    public_key_len: usize,
    out: *mut u8,
    out_len: usize,
) -> CryptoStatus {
    ffi_guard(|| {
        // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
        // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
        let public_key = match unsafe { read_slice(public_key, public_key_len) } {
            Ok(value) => value,
            Err(status) => return status,
        };
        match key_encoding::copy_fixed_public_key(public_key, SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN) {
            // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
            // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
            Ok(value) => unsafe { write_fixed(out, out_len, &value) },
            Err(error) => crate::error_status::key_management_status(error),
        }
    })
}

/// Validates and copies an encoded SLH-DSA-SHA2-128s public key.
///
/// # Safety
///
/// `public_key` must be valid for `public_key_len` bytes and `out` must point
/// to at least 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn rm_crypto_slh_dsa_sha2_128s_decode_public_key(
    public_key: *const u8,
    public_key_len: usize,
    out: *mut u8,
    out_len: usize,
) -> CryptoStatus {
    ffi_guard(|| {
        // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
        // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
        let public_key = match unsafe { read_slice(public_key, public_key_len) } {
            Ok(value) => value,
            Err(status) => return status,
        };
        match key_encoding::copy_fixed_public_key(public_key, SLH_DSA_SHA2_128S_PUBLIC_KEY_LEN) {
            // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
            // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
            Ok(value) => unsafe { write_fixed(out, out_len, &value) },
            Err(error) => crate::error_status::key_management_status(error),
        }
    })
}

/// Verifies an SLH-DSA-SHA2-128s detached signature.
///
/// # Safety
///
/// `public_key`, `message`, and `signature` must be valid for their lengths.
#[no_mangle]
pub unsafe extern "C" fn rm_crypto_slh_dsa_sha2_128s_verify(
    public_key: *const u8,
    public_key_len: usize,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> CryptoStatus {
    ffi_guard(|| {
        // SAFETY: The caller-owned ranges retain their validity and ownership.
        // The shared implementation validates lengths and aliasing before writing.
        unsafe {
            slh_dsa_verify(
                LEGACY_SUITE,
                public_key,
                public_key_len,
                message,
                message_len,
                signature,
                signature_len,
            )
        }
    })
}

/// SLH-DSA verify for a protobuf `SignatureAlgorithm` value.
///
/// # Safety
///
/// The caller keeps input ranges initialized and readable and output ranges
/// writable for their specified lengths until return. Outputs must be
/// disjoint from inputs and each other. Buffer ownership stays with the caller,
/// who must clear any secret key output after use.
#[no_mangle]
pub unsafe extern "C" fn rm_crypto_slh_dsa_verify(
    suite: i32,
    public_key: *const u8,
    public_key_len: usize,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> CryptoStatus {
    ffi_guard(|| {
        // SAFETY: The caller retains ownership of the given ranges for this call.
        // The shared implementation validates lengths and aliasing within this guard.
        unsafe {
            slh_dsa_verify(
                suite,
                public_key,
                public_key_len,
                message,
                message_len,
                signature,
                signature_len,
            )
        }
    })
}

unsafe fn slh_dsa_verify(
    suite: i32,
    public_key: *const u8,
    public_key_len: usize,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> CryptoStatus {
    let algorithm = match slh_dsa_algorithm_from_proto(suite) {
        Ok(value) => value,
        Err(_) => return verify_status(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
    };
    let Some(sizes) = algorithm.slh_dsa_sizes() else {
        return CRYPTO_INTERNAL_ERROR;
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let public_key = match unsafe { read_slice(public_key, public_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    if public_key.len() != sizes.public_key {
        return CRYPTO_INVALID_KEY;
    }
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let message = match unsafe { read_slice(message, message_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let signature = match unsafe { read_slice(signature, signature_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    if signature.len() != sizes.signature {
        return CRYPTO_INVALID_SIGNATURE;
    }
    match reallyme_crypto::operations::signature::verify(algorithm, public_key, message, signature)
    {
        Ok(()) => CRYPTO_OK,
        Err(error) => verify_status(error),
    }
}
