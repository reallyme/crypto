// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::{Algorithm, CryptoError};
use slh_dsa::signature::Signer;
use slh_dsa::{ParameterSet, SigningKey};

include!("../gen/sign.rs");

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
