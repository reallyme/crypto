// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! C ABI surface for RSA signature verification.
#![allow(unsafe_code)]

use crate::guard::ffi_guard;
use crate::pointer::read_slice;
use crate::signature_status::verify_status;
use crate::status::{CryptoStatus, CRYPTO_INVALID_ARGUMENT, CRYPTO_OK};
use reallyme_crypto::rsa as crypto_rsa;

/// # Safety
/// Called only by the generated entry point inside its pointer scope.
/// All borrowed ranges must satisfy the exported function's contract.
unsafe fn run_rsa_verify_pkcs1v15(args: RsaVerifyPkcs1v15Args) -> CryptoStatus {
    let RsaVerifyPkcs1v15Args {
        public_key_der,
        public_key_der_len,
        public_key_encoding,
        hash_suite,
        message,
        message_len,
        signature,
        signature_len,
    } = args;
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let public_key_der = match unsafe { read_slice(public_key_der, public_key_der_len) } {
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
    let signature = match unsafe { read_slice(signature, signature_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let encoding = match crypto_rsa::RsaPublicKeyDerEncoding::from_ffi_id(public_key_encoding) {
        Some(value) => value,
        None => return CRYPTO_INVALID_ARGUMENT,
    };
    let hash = match crypto_rsa::RsaHash::from_ffi_id(hash_suite) {
        Some(value) => value,
        None => return CRYPTO_INVALID_ARGUMENT,
    };
    match reallyme_crypto::operations::signature::verify_rsa_pkcs1v15(
        public_key_der,
        encoding,
        hash,
        message,
        signature,
    ) {
        Ok(()) => CRYPTO_OK,
        Err(error) => verify_status(error),
    }
}

/// # Safety
/// Called only by the generated entry point inside its pointer scope.
/// All borrowed ranges must satisfy the exported function's contract.
unsafe fn run_rsa_verify_pss(args: RsaVerifyPssArgs) -> CryptoStatus {
    let RsaVerifyPssArgs {
        public_key_der,
        public_key_der_len,
        public_key_encoding,
        message_hash_suite,
        mgf1_hash_suite,
        salt_len,
        message,
        message_len,
        signature,
        signature_len,
    } = args;
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let public_key_der = match unsafe { read_slice(public_key_der, public_key_der_len) } {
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
    let signature = match unsafe { read_slice(signature, signature_len) } {
        Ok(value) => value,
        Err(status) => return status,
    };
    let encoding = match crypto_rsa::RsaPublicKeyDerEncoding::from_ffi_id(public_key_encoding) {
        Some(value) => value,
        None => return CRYPTO_INVALID_ARGUMENT,
    };
    let message_hash = match crypto_rsa::RsaHash::from_ffi_id(message_hash_suite) {
        Some(value) => value,
        None => return CRYPTO_INVALID_ARGUMENT,
    };
    let mgf1_hash = match crypto_rsa::RsaHash::from_ffi_id(mgf1_hash_suite) {
        Some(value) => value,
        None => return CRYPTO_INVALID_ARGUMENT,
    };
    let params = crypto_rsa::RsaPssParams {
        message_hash,
        mgf1_hash,
        salt_len,
    };
    match reallyme_crypto::operations::signature::verify_rsa_pss(
        public_key_der,
        encoding,
        params,
        message,
        signature,
    ) {
        Ok(()) => CRYPTO_OK,
        Err(error) => verify_status(error),
    }
}

include!("gen/rsa.rs");
