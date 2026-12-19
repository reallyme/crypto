// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::{Algorithm, CryptoError};
use slh_dsa::signature::Verifier;
use slh_dsa::{ParameterSet, Signature, VerifyingKey};

include!("../gen/verify.rs");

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
