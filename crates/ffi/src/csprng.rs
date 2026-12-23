// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! C ABI surface for the operating-system CSPRNG helpers.
#![allow(unsafe_code)]

use crate::pointer::{write_fixed, write_slice};
use crate::status::{
    CryptoStatus, CRYPTO_BUFFER_TOO_SMALL, CRYPTO_INTERNAL_ERROR, CRYPTO_INVALID_ARGUMENT,
};
use crypto_core::RngOutputKind;
use zeroize::Zeroizing;

include!("gen/csprng.rs");

// Check the destination before requesting entropy. The projection must return
// exactly the schema-selected width and borrow from the clearing owner.
unsafe fn generate_fixed<T, const N: usize>(
    generate: fn() -> Result<T, crypto_core::CryptoError>,
    bytes: fn(&T) -> &[u8; N],
    (output, capacity): (*mut u8, usize),
) -> CryptoStatus {
    // SAFETY: The caller grants exclusive writable storage for this call.
    // No reference escapes this check or remains live while the RNG runs.
    if let Err(status) = unsafe { write_slice(output, capacity) } {
        return status;
    }
    if capacity < N {
        return CRYPTO_BUFFER_TOO_SMALL;
    }
    let Ok(value) = generate() else {
        return CRYPTO_INTERNAL_ERROR;
    };
    // SAFETY: The caller retains the checked destination. The source belongs
    // to the local owner and write_fixed checks disjointness before copying.
    unsafe { write_fixed(output, capacity, bytes(&value)) }
}

unsafe fn generate_bytes((output_out, output_out_len): (*mut u8, usize)) -> CryptoStatus {
    if output_out_len == 0 {
        return CRYPTO_INVALID_ARGUMENT;
    }
    // SAFETY: The C caller keeps this output exclusively writable for the stated length until the call
    // returns. write_slice bounds it and excludes borrowed input ranges; ownership stays with the caller.
    if let Err(status) = unsafe { write_slice(output_out, output_out_len) } {
        return status;
    }

    // Generate transactionally so an RNG that reports failure after a
    // partial fill never leaves caller-owned memory containing partial or
    // attacker-misinterpreted output. `try_reserve_exact` also turns an
    // unreasonable allocation request into a deterministic status instead
    // of relying on an infallible allocation path.
    let mut generated = Zeroizing::new(Vec::new());
    if generated.try_reserve_exact(output_out_len).is_err() {
        return CRYPTO_INTERNAL_ERROR;
    }
    generated.resize(output_out_len, 0_u8);
    if reallyme_crypto::operations::random::fill_bytes(&mut generated, RngOutputKind::Generic)
        .is_err()
    {
        return CRYPTO_INTERNAL_ERROR;
    }
    // SAFETY: The C caller keeps this output writable for the stated length until the call returns.
    // write_fixed bounds the copy and rejects overlap with borrowed inputs; ownership stays with the caller.
    unsafe { write_fixed(output_out, output_out_len, &generated) }
}
