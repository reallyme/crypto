// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Semantic owner for public-key byte encoding helpers.

use super::OperationError;
use crate::secret_material::{bind_operation_policy, SecretMaterialOperation};

include!("../gen/key_encoding.rs");

fn with_key_policy<T>(
    convert: impl FnOnce() -> Result<T, OperationError>,
) -> Result<T, OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::PublicKeyEncoding);
    convert()
}

#[cfg(any(
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "secp256k1",
    feature = "ed25519",
    feature = "x25519"
))]
fn convert_public_key<T>(
    convert: impl FnOnce() -> Result<T, OperationError>,
) -> Result<T, OperationError> {
    with_key_policy(convert).map_err(|error| {
        if error == OperationError::PRIMITIVE_INVALID_KEY {
            OperationError::PRIMITIVE_INVALID_PUBLIC_KEY
        } else {
            error
        }
    })
}

// X-Wing format conversion promises only a fixed-width copy. Its composite
// key is not a standalone ML-KEM encapsulation key.
#[cfg(feature = "x-wing")]
fn x_wing_bytes(key: &[u8]) -> Result<&[u8], OperationError> {
    if key.len() != crypto_x_wing::X_WING_768_PUBLIC_KEY_LEN {
        return Err(OperationError::PRIMITIVE_INVALID_PUBLIC_KEY);
    }
    Ok(key)
}

// FIPS 205 encodes two fixed-width hash values with no forbidden bit patterns.
#[cfg(feature = "slh-dsa")]
fn slh_dsa_bytes(algorithm: crypto_core::Algorithm, key: &[u8]) -> Result<&[u8], OperationError> {
    let sizes = algorithm
        .slh_dsa_sizes()
        .ok_or(OperationError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
    if key.len() != sizes.public_key {
        return Err(OperationError::PRIMITIVE_INVALID_KEY);
    }
    Ok(key)
}
