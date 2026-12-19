// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::kem_status::{
    kem_decapsulation_status, kem_encapsulation_status, kem_key_management_status,
};
use crate::pointer::{read_slice, validate_disjoint_output_pair, write_fixed, write_fixed_pair};
use crate::status::{CryptoStatus, CRYPTO_OK};
use crypto_core::Algorithm;

pub(super) unsafe fn generate_kem_keypair(
    algorithm: Algorithm,
    (public_out, public_out_len): (*mut u8, usize),
    (secret_out, secret_out_len): (*mut u8, usize),
) -> CryptoStatus {
    let output_status =
        validate_disjoint_output_pair(public_out, public_out_len, secret_out, secret_out_len);
    if output_status != CRYPTO_OK {
        return output_status;
    }
    // `secret` is `Zeroizing<Vec<u8>>`: the Rust-side buffer is wiped when it
    // drops after being copied out. The caller owns the copy written to
    // `secret_out` and is responsible for zeroizing it after use.
    let key_pair = match reallyme_crypto::operations::kem::generate_key_pair(algorithm) {
        Ok(value) => value,
        Err(error) => return kem_key_management_status(error),
    };
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // Both capacities and all input/output ranges are checked before either copy; ownership stays with the caller.
    unsafe {
        write_fixed_pair(
            public_out,
            public_out_len,
            &key_pair.public_key,
            secret_out,
            secret_out_len,
            &key_pair.secret_key,
        )
    }
}

pub(super) unsafe fn generate_keypair_from_seed(
    algorithm: Algorithm,
    (secret_key, secret_key_len): (*const u8, usize),
    (public_out, public_out_len): (*mut u8, usize),
    (secret_out, secret_out_len): (*mut u8, usize),
) -> CryptoStatus {
    let output_status =
        validate_disjoint_output_pair(public_out, public_out_len, secret_out, secret_out_len);
    if output_status != CRYPTO_OK {
        return output_status;
    }
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let secret_key = match unsafe { read_slice(secret_key, secret_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let key_pair = match reallyme_crypto::operations::kem::derive_key_pair(algorithm, secret_key) {
        Ok(value) => value,
        Err(error) => return kem_key_management_status(error),
    };
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // Both capacities and all input/output ranges are checked before either copy; ownership stays with the caller.
    unsafe {
        write_fixed_pair(
            public_out,
            public_out_len,
            &key_pair.public_key,
            secret_out,
            secret_out_len,
            &key_pair.secret_key,
        )
    }
}

pub(super) unsafe fn encapsulate_kem(
    algorithm: Algorithm,
    (public_key, public_key_len): (*const u8, usize),
    (ciphertext_out, ciphertext_out_len): (*mut u8, usize),
    (shared_secret_out, shared_secret_out_len): (*mut u8, usize),
) -> CryptoStatus {
    let output_status = validate_disjoint_output_pair(
        ciphertext_out,
        ciphertext_out_len,
        shared_secret_out,
        shared_secret_out_len,
    );
    if output_status != CRYPTO_OK {
        return output_status;
    }
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let public_key = match unsafe { read_slice(public_key, public_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // `shared_secret` is `Zeroizing<Vec<u8>>`: the Rust-side buffer is wiped
    // on drop after the copy out. The caller owns the copy written to
    // `shared_secret_out` and is responsible for zeroizing it after use.
    let encapsulation = match reallyme_crypto::operations::kem::encapsulate(algorithm, public_key) {
        Ok(value) => value,
        Err(error) => return kem_encapsulation_status(error),
    };
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // Both capacities and all input/output ranges are checked before either copy; ownership stays with the caller.
    unsafe {
        write_fixed_pair(
            ciphertext_out,
            ciphertext_out_len,
            &encapsulation.ciphertext,
            shared_secret_out,
            shared_secret_out_len,
            &encapsulation.shared_secret,
        )
    }
}

#[cfg(feature = "test-vectors")]
pub(super) unsafe fn encapsulate_derand(
    algorithm: Algorithm,
    (public_key, public_key_len): (*const u8, usize),
    (randomness, randomness_len): (*const u8, usize),
    (ciphertext_out, ciphertext_out_len): (*mut u8, usize),
    (shared_secret_out, shared_secret_out_len): (*mut u8, usize),
) -> CryptoStatus {
    let output_status = validate_disjoint_output_pair(
        ciphertext_out,
        ciphertext_out_len,
        shared_secret_out,
        shared_secret_out_len,
    );
    if output_status != CRYPTO_OK {
        return output_status;
    }
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let public_key = match unsafe { read_slice(public_key, public_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let randomness = match unsafe { read_slice(randomness, randomness_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let encapsulation = match reallyme_crypto::operations::kem::encapsulate_derand(
        algorithm, public_key, randomness,
    ) {
        Ok(value) => value,
        Err(error) => return kem_encapsulation_status(error),
    };
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // Both capacities and all input/output ranges are checked before either copy; ownership stays with the caller.
    unsafe {
        write_fixed_pair(
            ciphertext_out,
            ciphertext_out_len,
            &encapsulation.ciphertext,
            shared_secret_out,
            shared_secret_out_len,
            &encapsulation.shared_secret,
        )
    }
}

pub(super) unsafe fn decapsulate(
    algorithm: Algorithm,
    (ciphertext, ciphertext_len): (*const u8, usize),
    (secret_key, secret_key_len): (*const u8, usize),
    (shared_secret_out, shared_secret_out_len): (*mut u8, usize),
) -> CryptoStatus {
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let ciphertext = match unsafe { read_slice(ciphertext, ciphertext_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let secret_key = match unsafe { read_slice(secret_key, secret_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // The decapsulated secret is `Zeroizing<Vec<u8>>`: the Rust-side buffer
    // is wiped on drop after the copy out. The caller owns the copy written
    // to `shared_secret_out` and is responsible for zeroizing it after use.
    let shared_secret =
        match reallyme_crypto::operations::kem::decapsulate(algorithm, ciphertext, secret_key) {
            Ok(value) => value,
            Err(error) => return kem_decapsulation_status(error),
        };
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
    unsafe { write_fixed(shared_secret_out, shared_secret_out_len, &shared_secret) }
}

pub(super) unsafe fn derive_public(
    algorithm: Algorithm,
    (secret_key, secret_key_len): (*const u8, usize),
    (public_out, public_out_len): (*mut u8, usize),
) -> CryptoStatus {
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let secret_key = match unsafe { read_slice(secret_key, secret_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let key_pair = match reallyme_crypto::operations::kem::derive_key_pair(algorithm, secret_key) {
        Ok(value) => value,
        Err(error) => return kem_key_management_status(error),
    };
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
    unsafe { write_fixed(public_out, public_out_len, &key_pair.public_key) }
}
