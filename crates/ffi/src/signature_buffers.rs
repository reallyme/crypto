// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::pointer::{read_slice, validate_disjoint_output_pair, write_fixed, write_fixed_pair};
use crate::signature_status::{key_management_status, sign_status, verify_status};
use crate::status::{CryptoStatus, CRYPTO_INVALID_KEY, CRYPTO_INVALID_SIGNATURE, CRYPTO_OK};
use crypto_core::Algorithm;

pub(super) unsafe fn generate_signing_keypair(
    algorithm: Algorithm,
    (public_out, public_out_len): (*mut u8, usize),
    (secret_key_out, secret_key_out_len): (*mut u8, usize),
) -> CryptoStatus {
    let output_status = validate_disjoint_output_pair(
        public_out,
        public_out_len,
        secret_key_out,
        secret_key_out_len,
    );
    if output_status != CRYPTO_OK {
        return output_status;
    }
    // `secret` is `Zeroizing<Vec<u8>>`: the Rust-side buffer is wiped when it
    // drops after being copied out. The caller owns the copy written to
    // `secret_key_out` and is responsible for zeroizing it after use.
    let key_pair = match reallyme_crypto::operations::signature::generate_key_pair(algorithm) {
        Ok(value) => value,
        Err(error) => return key_management_status(error),
    };
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // Both capacities and all input/output ranges are checked before either copy; ownership stays with the caller.
    unsafe {
        write_fixed_pair(
            public_out,
            public_out_len,
            &key_pair.public_key,
            secret_key_out,
            secret_key_out_len,
            &key_pair.secret_key,
        )
    }
}

pub(super) unsafe fn generate_keypair_from_secret<const N: usize>(
    algorithm: Algorithm,
    (secret_key, secret_key_len): (*const u8, usize),
    (public_out, public_out_len): (*mut u8, usize),
    (secret_key_out, secret_key_out_len): (*mut u8, usize),
) -> CryptoStatus {
    let output_status = validate_disjoint_output_pair(
        public_out,
        public_out_len,
        secret_key_out,
        secret_key_out_len,
    );
    if output_status != CRYPTO_OK {
        return output_status;
    }
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let secret_key = match unsafe { read_slice(secret_key, secret_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let secret_key = match <&[u8; N]>::try_from(secret_key) {
        Ok(value) => value,
        Err(_) => return CRYPTO_INVALID_KEY,
    };
    let key_pair =
        match reallyme_crypto::operations::signature::derive_key_pair(algorithm, secret_key) {
            Ok(value) => value,
            Err(error) => return key_management_status(error),
        };
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // Both capacities and all input/output ranges are checked before either copy; ownership stays with the caller.
    unsafe {
        write_fixed_pair(
            public_out,
            public_out_len,
            &key_pair.public_key,
            secret_key_out,
            secret_key_out_len,
            &key_pair.secret_key,
        )
    }
}

pub(super) unsafe fn sign_message(
    algorithm: Algorithm,
    seed_len: usize,
    (secret_seed, secret_seed_len): (*const u8, usize),
    (message, message_len): (*const u8, usize),
    (signature_out, signature_out_len): (*mut u8, usize),
) -> CryptoStatus {
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let secret_seed = match unsafe { read_slice(secret_seed, secret_seed_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    if secret_seed.len() != seed_len {
        return CRYPTO_INVALID_KEY;
    }
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let message = match unsafe { read_slice(message, message_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    match reallyme_crypto::operations::signature::sign(algorithm, secret_seed, message) {
        // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
        // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
        Ok(value) => unsafe { write_fixed(signature_out, signature_out_len, &value) },
        Err(error) => sign_status(error),
    }
}

pub(super) unsafe fn verify_signature(
    algorithm: Algorithm,
    expected_public_len: usize,
    expected_signature_len: usize,
    (public_key, public_key_len): (*const u8, usize),
    (message, message_len): (*const u8, usize),
    (signature, signature_len): (*const u8, usize),
) -> CryptoStatus {
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let public_key = match unsafe { read_slice(public_key, public_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    if public_key.len() != expected_public_len {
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
    if signature.len() != expected_signature_len {
        return CRYPTO_INVALID_SIGNATURE;
    }
    match reallyme_crypto::operations::signature::verify(algorithm, public_key, message, signature)
    {
        Ok(()) => CRYPTO_OK,
        Err(error) => verify_status(error),
    }
}
