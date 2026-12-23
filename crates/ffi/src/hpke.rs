// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! C ABI surface for HPKE Base-mode encryption.
#![allow(unsafe_code)]

use crate::error_status::{hpke_status, hpke_status as seal_status};
use crate::guard::ffi_guard;
use crate::pointer::{
    read_slice, validate_disjoint_len_outputs, validate_disjoint_output_len_cross_pair,
    validate_disjoint_output_pair, validate_output_len_pair, write_fixed, write_len,
};
use crate::status::{
    CryptoStatus, CRYPTO_BUFFER_TOO_SMALL, CRYPTO_INVALID_ARGUMENT, CRYPTO_INVALID_CIPHERTEXT,
    CRYPTO_OK,
};
use reallyme_crypto::hpke::{HpkeOpenRequest, HpkeSealRequest, HpkeSuite};
use reallyme_crypto::operations::hpke::{open_base, seal_base};
use zeroize::Zeroize;

/// FFI suite selector for DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM.
pub use crypto_core::contract_constants::ffi_suite::HPKE_SUITE_P256_SHA256_AES256GCM;
/// FFI suite selector for DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305.
pub use crypto_core::contract_constants::ffi_suite::HPKE_SUITE_X25519_SHA256_CHACHA20_POLY1305;

/// # Safety
/// Called only by the generated entry point inside its pointer scope.
/// All borrowed ranges must satisfy the exported function's contract.
unsafe fn run_hpke_seal_base(args: HpkeSealBaseArgs) -> CryptoStatus {
    let HpkeSealBaseArgs {
        suite,
        recipient_public_key,
        recipient_public_key_len,
        info,
        info_len,
        aad,
        aad_len,
        plaintext,
        plaintext_len,
        encapsulated_key_out,
        encapsulated_key_out_len,
        encapsulated_key_len_out,
        ciphertext_out,
        ciphertext_out_len,
        ciphertext_len_out,
    } = args;
    let encapsulated_len_status = validate_output_len_pair(
        encapsulated_key_out,
        encapsulated_key_out_len,
        encapsulated_key_len_out,
    );
    if encapsulated_len_status != CRYPTO_OK {
        return encapsulated_len_status;
    }
    let ciphertext_len_status =
        validate_output_len_pair(ciphertext_out, ciphertext_out_len, ciphertext_len_out);
    if ciphertext_len_status != CRYPTO_OK {
        return ciphertext_len_status;
    }
    let cross_output_status = validate_disjoint_output_len_cross_pair(
        ciphertext_out,
        ciphertext_out_len,
        encapsulated_key_len_out,
    );
    if cross_output_status != CRYPTO_OK {
        return cross_output_status;
    }
    let cross_len_status = validate_disjoint_output_len_cross_pair(
        encapsulated_key_out,
        encapsulated_key_out_len,
        ciphertext_len_out,
    );
    if cross_len_status != CRYPTO_OK {
        return cross_len_status;
    }
    let output_status = validate_disjoint_output_pair(
        encapsulated_key_out,
        encapsulated_key_out_len,
        ciphertext_out,
        ciphertext_out_len,
    );
    if output_status != CRYPTO_OK {
        return output_status;
    }
    let len_output_status =
        validate_disjoint_len_outputs(encapsulated_key_len_out, ciphertext_len_out);
    if len_output_status != CRYPTO_OK {
        return len_output_status;
    }
    let suite = match hpke_suite(suite) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let recipient_public_key =
            // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
            // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
            match unsafe { read_slice(recipient_public_key, recipient_public_key_len) } {
                Ok(value) => value,
                Err(status) => return status,
            };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let info = match unsafe { read_slice(info, info_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let aad = match unsafe { read_slice(aad, aad_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let plaintext = match unsafe { read_slice(plaintext, plaintext_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };

    let expected_ciphertext_len = match plaintext.len().checked_add(suite.tag_len()) {
        Some(value) => value,
        None => return CRYPTO_INVALID_ARGUMENT,
    };
    let encapsulated_key_len = match suite.public_key_len() {
        Ok(value) => value,
        Err(error) => return seal_status(error),
    };
    if encapsulated_key_out_len < encapsulated_key_len
        || ciphertext_out_len < expected_ciphertext_len
    {
        return CRYPTO_BUFFER_TOO_SMALL;
    }

    let sealed = match seal_base(&HpkeSealRequest {
        suite,
        recipient_public_key,
        info,
        aad,
        plaintext,
    }) {
        Ok(value) => value,
        Err(error) => return hpke_status(error),
    };

    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
    let status = unsafe {
        write_fixed(
            encapsulated_key_out,
            encapsulated_key_out_len,
            &sealed.encapsulated_key,
        )
    };
    if status != CRYPTO_OK {
        return status;
    }
    // SAFETY: The C caller provides an aligned, writable length slot for this call. write_len validates the
    // slot before writing; the caller retains ownership.
    let status = unsafe { write_len(encapsulated_key_len_out, sealed.encapsulated_key.len()) };
    if status != CRYPTO_OK {
        return status;
    }
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
    let status = unsafe { write_fixed(ciphertext_out, ciphertext_out_len, &sealed.ciphertext) };
    if status != CRYPTO_OK {
        return status;
    }
    // SAFETY: The C caller provides an aligned, writable length slot for this call. write_len validates the
    // slot before writing; the caller retains ownership.
    unsafe { write_len(ciphertext_len_out, sealed.ciphertext.len()) }
}

/// # Safety
/// Called only by the generated entry point inside its pointer scope.
/// All borrowed ranges must satisfy the exported function's contract.
unsafe fn run_hpke_open_base(args: HpkeOpenBaseArgs) -> CryptoStatus {
    let HpkeOpenBaseArgs {
        suite,
        encapsulated_key,
        encapsulated_key_len,
        recipient_private_key,
        recipient_private_key_len,
        info,
        info_len,
        aad,
        aad_len,
        ciphertext,
        ciphertext_len,
        plaintext_out,
        plaintext_out_len,
        plaintext_len_out,
    } = args;
    let len_status = validate_output_len_pair(plaintext_out, plaintext_out_len, plaintext_len_out);
    if len_status != CRYPTO_OK {
        return len_status;
    }
    let suite = match hpke_suite(suite) {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let encapsulated_key = match unsafe { read_slice(encapsulated_key, encapsulated_key_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let recipient_private_key =
            // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
            // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
            match unsafe { read_slice(recipient_private_key, recipient_private_key_len) } {
                Ok(value) => value,
                Err(status) => return status,
            };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let info = match unsafe { read_slice(info, info_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let aad = match unsafe { read_slice(aad, aad_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let ciphertext = match unsafe { read_slice(ciphertext, ciphertext_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let expected_plaintext_len = match ciphertext.len().checked_sub(suite.tag_len()) {
        Some(value) => value,
        None => return CRYPTO_INVALID_CIPHERTEXT,
    };
    if plaintext_out_len < expected_plaintext_len {
        return CRYPTO_BUFFER_TOO_SMALL;
    }

    let mut opened = match open_base(&HpkeOpenRequest {
        suite,
        encapsulated_key,
        recipient_private_key,
        info,
        aad,
        ciphertext,
    }) {
        Ok(value) => value,
        Err(error) => return hpke_status(error),
    };

    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
    let status = unsafe { write_fixed(plaintext_out, plaintext_out_len, &opened.plaintext) };
    if status != CRYPTO_OK {
        opened.plaintext.zeroize();
        return status;
    }
    // SAFETY: The C caller provides an aligned, writable length slot for this call. write_len validates the
    // slot before writing; the caller retains ownership.
    let status = unsafe { write_len(plaintext_len_out, opened.plaintext.len()) };
    opened.plaintext.zeroize();
    status
}

fn hpke_suite(suite: u32) -> Result<HpkeSuite, CryptoStatus> {
    match suite {
        HPKE_SUITE_P256_SHA256_AES256GCM => {
            Ok(reallyme_crypto::hpke::HPKE_DHKEM_P256_HKDF_SHA256_AES256GCM)
        }
        HPKE_SUITE_X25519_SHA256_CHACHA20_POLY1305 => {
            Ok(reallyme_crypto::hpke::HPKE_DHKEM_X25519_HKDF_SHA256_CHACHA20POLY1305)
        }
        _ => Err(CRYPTO_INVALID_ARGUMENT),
    }
}

include!("gen/hpke.rs");
