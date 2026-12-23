// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! C ABI surface for Argon2id password-based key derivation.
#![allow(unsafe_code)]

use crate::error_status::kdf_status as map_operation_error;
use crate::guard::ffi_guard;
use crate::pointer::{read_slice, validate_derivation_buffers, write_fixed};
use crate::status::{
    CryptoStatus, CRYPTO_BUFFER_TOO_SMALL, CRYPTO_INVALID_ARGUMENT, CRYPTO_INVALID_KEY,
};
use reallyme_crypto::argon2id::{
    Argon2KdfVersion, Argon2Profile, Argon2Salt, Argon2Secret, DeriveKeyRequest,
};
use zeroize::Zeroize;

include!("gen/argon2id_widths.rs");

/// # Safety
/// Called only by the generated entry point inside its pointer scope.
/// All borrowed ranges must satisfy the exported function's contract.
unsafe fn run_argon2id_derive_key(args: Argon2idDeriveKeyArgs) -> CryptoStatus {
    let Argon2idDeriveKeyArgs {
        kdf_version,
        secret,
        secret_len,
        salt,
        salt_len,
        derived_key_out,
        derived_key_out_len,
    } = args;
    if derived_key_out_len < ARGON2ID_DERIVED_KEY_LEN {
        return CRYPTO_BUFFER_TOO_SMALL;
    }
    if let Err(status) = validate_derivation_buffers(
        &[(secret, secret_len), (salt, salt_len)],
        derived_key_out,
        derived_key_out_len,
    ) {
        return status;
    }

    let profile = match Argon2KdfVersion::try_from(kdf_version) {
        Ok(version) => Argon2Profile::from(version),
        Err(_) => return CRYPTO_INVALID_ARGUMENT,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let secret = match unsafe { read_slice(secret, secret_len) } {
        Ok(value) => match Argon2Secret::from_slice(value, profile) {
            Ok(secret) => secret,
            Err(_) => return CRYPTO_INVALID_KEY,
        },
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let salt = match unsafe { read_slice(salt, salt_len) } {
        Ok(value) => match Argon2Salt::from_slice(value, profile) {
            Ok(salt) => salt,
            Err(_) => return CRYPTO_INVALID_ARGUMENT,
        },
        Err(status) => return status,
    };

    let request = DeriveKeyRequest {
        profile,
        secret: &secret,
        salt: &salt,
    };
    let mut derived = match reallyme_crypto::operations::kdf::derive_argon2id(&request) {
        Ok(value) => value,
        Err(error) => return map_operation_error(error),
    };
    let status =
            // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
            // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
            unsafe { write_fixed(derived_key_out, derived_key_out_len, derived.as_bytes()) };
    // Wipe the derived key explicitly at the copy-out (it also zeroizes
    // on drop), matching the AEAD path and bounding the secret's window.
    derived.zeroize();
    status
}

include!("gen/argon2id.rs");
