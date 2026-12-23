// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! C ABI surface for HKDF key derivation (SHA-256 / SHA3-256 suites).
#![allow(unsafe_code)]

use crate::guard::ffi_guard;
use crate::pointer::{read_slice, validate_derivation_buffers, write_fixed};
use crate::status::{CryptoStatus, CRYPTO_INVALID_ARGUMENT};
use reallyme_crypto::hkdf::{DeriveRequest, HkdfInfo, HkdfInputKeyMaterial, HkdfSalt, HkdfSuite};
use zeroize::Zeroize;

/// Suite selector value requesting HKDF with HMAC-SHA-256 (`1`).
pub use crypto_core::contract_constants::ffi_suite::HKDF_SUITE_SHA2_256;
/// Suite selector value requesting HKDF with HMAC-SHA3-256 (`2`).
pub use crypto_core::contract_constants::ffi_suite::HKDF_SUITE_SHA3_256;

fn suite_from_u32(value: u32) -> Result<HkdfSuite, CryptoStatus> {
    match value {
        HKDF_SUITE_SHA2_256 => Ok(HkdfSuite::Sha2_256),
        HKDF_SUITE_SHA3_256 => Ok(HkdfSuite::Sha3_256),
        _ => Err(CRYPTO_INVALID_ARGUMENT),
    }
}

/// # Safety
///
/// Non-empty raw inputs must remain initialized, readable, and immutable
/// for their declared lengths throughout this call. Raw outputs must name
/// live, exclusively writable allocations of their declared lengths and
/// must not alias inputs. Typed length outputs must also be aligned. The
/// caller retains ownership; an active pointer-range scope is required.
unsafe fn derive_to_output<const N: usize>(
    request: &DeriveRequest<'_>,
    output_out: *mut u8,
    output_out_len: usize,
) -> CryptoStatus {
    let mut output = match reallyme_crypto::operations::kdf::derive_hkdf::<N>(request) {
        Ok(value) => value,
        Err(_) => return CRYPTO_INVALID_ARGUMENT,
    };
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
    let status = unsafe { write_fixed(output_out, output_out_len, output.as_bytes()) };
    // `HkdfOutput` zeroizes on drop, but wipe the derived key material
    // explicitly here so its lifetime ends at the copy-out, matching the
    // AEAD path and keeping the secret's residency window minimal.
    output.zeroize();
    status
}

/// # Safety
/// Called only by the generated entry point inside its pointer scope.
/// All borrowed ranges must satisfy the exported function's contract.
unsafe fn run_hkdf_derive(args: HkdfDeriveArgs) -> CryptoStatus {
    let HkdfDeriveArgs {
        suite,
        ikm,
        ikm_len,
        salt,
        salt_len,
        info,
        info_len,
        output_out,
        output_out_len,
    } = args;
    let suite = match suite_from_u32(suite) {
        Ok(value) => value,
        Err(status) => return status,
    };
    match output_out_len {
        16 | 24 | 32 | 48 | 64 => {}
        _ => return CRYPTO_INVALID_ARGUMENT,
    }
    if let Err(status) = validate_derivation_buffers(
        &[(ikm, ikm_len), (salt, salt_len), (info, info_len)],
        output_out,
        output_out_len,
    ) {
        return status;
    }

    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let ikm = match unsafe { read_slice(ikm, ikm_len) } {
        Ok(value) => match HkdfInputKeyMaterial::from_slice(value) {
            Ok(value) => value,
            Err(error) => return crate::error_status::kdf_status(error),
        },
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let salt_value = match unsafe { read_slice(salt, salt_len) } {
        Ok([]) => None,
        Ok(value) => match HkdfSalt::from_slice(value) {
            Ok(value) => Some(value),
            Err(error) => return crate::error_status::kdf_status(error),
        },
        Err(status) => return status,
    };
    // SAFETY: The C caller keeps this input readable and initialized for the stated length until the call
    // returns. read_slice bounds and registers the borrowed range; ownership stays with the caller.
    let info = match unsafe { read_slice(info, info_len) } {
        Ok(value) => match HkdfInfo::from_slice(value) {
            Ok(value) => value,
            Err(error) => return crate::error_status::kdf_status(error),
        },
        Err(status) => return status,
    };
    let request = DeriveRequest {
        suite,
        ikm: &ikm,
        salt: salt_value.as_ref(),
        info: &info,
    };

    // SAFETY: The caller keeps this output allocation exclusively writable
    // for output_out_len bytes and disjoint from the request's borrowed
    // inputs throughout the call. The selected helper validates its bounds.
    unsafe {
        match output_out_len {
            16 => derive_to_output::<16>(&request, output_out, output_out_len),
            24 => derive_to_output::<24>(&request, output_out, output_out_len),
            32 => derive_to_output::<32>(&request, output_out, output_out_len),
            48 => derive_to_output::<48>(&request, output_out, output_out_len),
            64 => derive_to_output::<64>(&request, output_out, output_out_len),
            _ => CRYPTO_INVALID_ARGUMENT,
        }
    }
}

include!("gen/hkdf.rs");
