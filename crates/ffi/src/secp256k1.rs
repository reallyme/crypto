// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::pointer::{read_slice, validate_disjoint_output_pair, write_fixed_pair};
use crate::signature_status::verify_status;
use crate::status::{CryptoStatus, CRYPTO_INVALID_KEY, CRYPTO_INVALID_SIGNATURE, CRYPTO_OK};
use crypto_core::Algorithm;
use reallyme_crypto::operations::key_encoding;

/// Length in bytes of a secp256k1 compact (r‖s) ECDSA signature (64).
pub use crypto_core::contract_constants::secp256k1::SECP256K1_ECDSA_JOSE_SIGNATURE_LEN as SECP256K1_SIGNATURE_LEN;
/// Length in bytes of a SEC1 compressed secp256k1 public key (33).
pub use crypto_core::contract_constants::secp256k1::SECP256K1_PUBLIC_KEY_COMPRESSED_LEN;
/// Length in bytes of a secp256k1 secret key (32).
pub use crypto_core::contract_constants::secp256k1::SECP256K1_SECRET_KEY_LEN;
/// Length in bytes of a SEC1 uncompressed secp256k1 public key (65).
pub use crypto_core::contract_constants::secp256k1::SECP256K1_UNCOMPRESSED_PUBLIC_KEY_LEN as SECP256K1_PUBLIC_KEY_UNCOMPRESSED_LEN;

include!("gen/secp256k1.rs");

unsafe fn verify(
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
    if signature.len() != SECP256K1_SIGNATURE_LEN {
        return CRYPTO_INVALID_SIGNATURE;
    }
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
    if public_key.len() != SECP256K1_PUBLIC_KEY_COMPRESSED_LEN
        && public_key.len() != SECP256K1_PUBLIC_KEY_UNCOMPRESSED_LEN
    {
        return CRYPTO_INVALID_KEY;
    }
    match reallyme_crypto::operations::signature::verify(
        Algorithm::Secp256k1,
        public_key,
        message,
        signature,
    ) {
        Ok(()) => CRYPTO_OK,
        Err(error) => verify_status(error),
    }
}

unsafe fn decompress(
    (public_key, public_key_len): (*const u8, usize),
    (x_out, x_out_len): (*mut u8, usize),
    (y_out, y_out_len): (*mut u8, usize),
) -> CryptoStatus {
    let output_status = validate_disjoint_output_pair(x_out, x_out_len, y_out, y_out_len);
    if output_status != CRYPTO_OK {
        return output_status;
    }
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let public_key = match unsafe { read_slice(public_key, public_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let (x, y) = match key_encoding::decompress_secp256k1_public_key(public_key) {
        Ok(value) => value,
        Err(error) => return crate::error_status::key_management_status(error),
    };
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // The pair writer checks both capacities and all aliases before either copy.
    unsafe { write_fixed_pair(x_out, x_out_len, &x, y_out, y_out_len, &y) }
}
