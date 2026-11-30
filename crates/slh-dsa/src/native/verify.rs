// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::parameter_set::with_parameter_set;
use crypto_core::{Algorithm, CryptoError};
use slh_dsa::signature::Verifier;
use slh_dsa::{ParameterSet, Signature, VerifyingKey};

/// Verify a detached pure SLH-DSA signature with an empty context.
pub fn verify(
    algorithm: Algorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    with_parameter_set!(
        algorithm,
        verify_with_parameter_set,
        public_key,
        message,
        signature
    )
}

fn verify_with_parameter_set<P: ParameterSet>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let verifying_key =
        VerifyingKey::<P>::try_from(public_key).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    let signature = Signature::<P>::try_from(signature)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_SIGNATURE)?;
    verifying_key
        .verify(message, &signature)
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_SIGNATURE)
}

/// Verify an SLH-DSA-SHA2-128s detached signature.
pub fn verify_slh_dsa_sha2_128s(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    verify(Algorithm::SlhDsaSha2_128s, public_key, message, signature)
}
