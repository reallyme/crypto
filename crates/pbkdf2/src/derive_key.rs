// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use pbkdf2::pbkdf2_hmac;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::constants::{
    PBKDF2_MAX_HMAC_EVALUATIONS, PBKDF2_SHA256_OUTPUT_LENGTH, PBKDF2_SHA512_OUTPUT_LENGTH,
};
use crate::types::{
    validate_output_len, Pbkdf2Iterations, Pbkdf2Output, Pbkdf2Password, Pbkdf2Prf, Pbkdf2Salt,
};

include!("gen/derive_key_requests.rs");

/// Derives PBKDF2 output keying material.
pub fn derive_key(request: &Pbkdf2Request<'_>) -> Result<Pbkdf2Output, CryptoError> {
    validate_output_len(request.output_len)?;
    let password = request.password.checked_bytes()?;
    let salt = request.salt.checked_bytes()?;
    let digest_length = match request.prf {
        Pbkdf2Prf::HmacSha256 => PBKDF2_SHA256_OUTPUT_LENGTH,
        Pbkdf2Prf::HmacSha512 => PBKDF2_SHA512_OUTPUT_LENGTH,
    };
    let blocks = request
        .output_len
        .checked_add(digest_length - 1)
        .and_then(|length| length.checked_div(digest_length))
        .ok_or(crypto_core::CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
    validate_work_factor(request.iterations.as_u32(), blocks)?;
    // Install drop-time cleanup before the backend writes derived key material.
    // This also covers unwinding or future early-return paths in this function.
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(request.output_len)
        .map_err(|_| CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
    output.resize(request.output_len, 0);
    match request.prf {
        Pbkdf2Prf::HmacSha256 => {
            pbkdf2_hmac::<Sha256>(password, salt, request.iterations.as_u32(), &mut output)
        }
        Pbkdf2Prf::HmacSha512 => {
            pbkdf2_hmac::<Sha512>(password, salt, request.iterations.as_u32(), &mut output)
        }
    }
    Ok(Pbkdf2Output::from_zeroizing(output))
}

fn validate_work_factor(iterations: u32, blocks: usize) -> Result<(), CryptoError> {
    let total_evaluations = u64::from(iterations)
        .checked_mul(
            u64::try_from(blocks)
                .map_err(|_| crypto_core::CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?,
        )
        .ok_or(crypto_core::CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
    if total_evaluations > PBKDF2_MAX_HMAC_EVALUATIONS {
        return Err(crypto_core::CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED);
    }
    Ok(())
}

#[cfg(test)]
#[path = "derive_key_tests.rs"]
mod tests;
