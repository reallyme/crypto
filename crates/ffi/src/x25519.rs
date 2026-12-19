// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::pointer::{read_slice, validate_disjoint_output_pair, write_fixed_pair};
use crate::status::{CryptoStatus, CRYPTO_INTERNAL_ERROR, CRYPTO_INVALID_KEY, CRYPTO_OK};
use crypto_core::Algorithm;

/// Length in bytes of an X25519 secret key (32).
pub use crypto_core::contract_constants::x25519::X25519_PRIVATE_KEY_LEN as X25519_SECRET_KEY_LEN;
/// Length in bytes of an X25519 public key (32).
pub use crypto_core::contract_constants::x25519::X25519_PUBLIC_KEY_LEN;
/// Length in bytes of an X25519 shared secret (32).
pub use crypto_core::contract_constants::x25519::X25519_SHARED_SECRET_LEN;

include!("gen/x25519.rs");

unsafe fn generate(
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
    let key_pair =
        match reallyme_crypto::operations::key_agreement::generate_key_pair(Algorithm::X25519) {
            Ok(value) => value,
            Err(_) => return CRYPTO_INTERNAL_ERROR,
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

unsafe fn derive(
    (seed, seed_len): (*const u8, usize),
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
    let seed = match unsafe { read_slice(seed, seed_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let seed = match <&[u8; X25519_SECRET_KEY_LEN]>::try_from(seed) {
        Ok(value) => value,
        Err(_) => return CRYPTO_INVALID_KEY,
    };
    let key_pair = match reallyme_crypto::operations::key_agreement::derive_key_pair(
        Algorithm::X25519,
        seed,
    ) {
        Ok(value) => value,
        Err(error) => return crate::error_status::key_management_status(error),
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
