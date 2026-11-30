// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::parameter_set::with_parameter_set;
use crypto_core::{Algorithm, CryptoError};
use slh_dsa::signature::Signer;
use slh_dsa::{ParameterSet, SigningKey};

/// Sign with pure SLH-DSA, using the empty context and deterministic mode.
pub fn sign(
    algorithm: Algorithm,
    secret_key: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    with_parameter_set!(algorithm, sign_with_parameter_set, secret_key, message)
}

fn sign_with_parameter_set<P: ParameterSet>(
    secret_key: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let signing_key =
        SigningKey::<P>::try_from(secret_key).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    let signature = signing_key
        .try_sign(message)
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    Ok(signature.to_vec())
}

/// Sign a message using SLH-DSA-SHA2-128s.
pub fn sign_slh_dsa_sha2_128s(secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
    sign(Algorithm::SlhDsaSha2_128s, secret_key, message)
}
