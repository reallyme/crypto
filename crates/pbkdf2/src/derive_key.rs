// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use zeroize::Zeroizing;

use crate::constants::PBKDF2_MAX_HMAC_EVALUATIONS;
use crate::types::{
    validate_output_len, Pbkdf2Iterations, Pbkdf2Output, Pbkdf2Password, Pbkdf2Prf, Pbkdf2Salt,
};

include!("gen/derive_key_requests.rs");

include!("gen/provider.rs");

fn derive_with(
    request: &Pbkdf2Request<'_>,
    digest_length: usize,
    derive: impl FnOnce(&[u8], &[u8], u32, &mut [u8]),
) -> Result<Pbkdf2Output, CryptoError> {
    validate_output_len(request.output_len)?;
    let password = request.password.checked_bytes()?;
    let salt = request.salt.checked_bytes()?;
    let blocks = request
        .output_len
        .checked_sub(1)
        .and_then(|last| last.checked_div(digest_length))
        .and_then(|index| index.checked_add(1))
        .ok_or(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
    validate_work_factor(request.iterations.as_u32(), blocks)?;
    // Install drop-time cleanup before the backend writes derived key material.
    // This also covers unwinding or future early-return paths in this function.
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(request.output_len)
        .map_err(|_| CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
    output.resize(request.output_len, 0);
    derive(password, salt, request.iterations.as_u32(), &mut output);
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
