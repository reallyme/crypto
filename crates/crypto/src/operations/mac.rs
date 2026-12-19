// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Semantic owner for MAC operations.

use crypto_core::MacAlgorithm;

use super::OperationError;
#[cfg(all(feature = "hmac", any(feature = "native", feature = "wasm")))]
use crate::secret_material::{bind_operation_policy, SecretMaterialOperation};

include!("../gen/mac_signatures.rs");

/// Computes a MAC tag for the selected algorithm.
///
/// The operation layer owns MAC algorithm selection so adapter boundaries route
/// through one typed error contract instead of duplicating HMAC semantics.
pub fn authenticate(algorithm: MacAlgorithm, key: &[u8], message: &[u8]) -> AuthenticateResult {
    #[cfg(all(feature = "hmac", any(feature = "native", feature = "wasm")))]
    {
        let key = crypto_hmac::HmacKey::from_slice(key)?;
        authenticate_tag(algorithm, &key, message).map(crypto_hmac::HmacTag::into_vec)
    }

    #[cfg(not(all(feature = "hmac", any(feature = "native", feature = "wasm"))))]
    {
        let _ = (algorithm, key, message);
        unsupported_mac()
    }
}

/// Verifies a MAC tag for the selected algorithm.
pub fn verify(algorithm: MacAlgorithm, key: &[u8], message: &[u8], tag: &[u8]) -> VerifyResult {
    #[cfg(all(feature = "hmac", any(feature = "native", feature = "wasm")))]
    {
        let key = crypto_hmac::HmacKey::from_slice(key)?;
        verify_tag(algorithm, &key, message, tag)
    }

    #[cfg(not(all(feature = "hmac", any(feature = "native", feature = "wasm"))))]
    {
        let _ = (algorithm, key, message, tag);
        unsupported_mac()
    }
}

#[cfg(all(feature = "hmac", any(feature = "native", feature = "wasm")))]
pub(crate) fn authenticate_tag(
    algorithm: MacAlgorithm,
    key: &crypto_hmac::HmacKey,
    message: &[u8],
) -> Result<crypto_hmac::HmacTag, OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::MacAuthenticate);
    crypto_hmac::authenticate(algorithm, key, message)
}

#[cfg(all(feature = "hmac", any(feature = "native", feature = "wasm")))]
pub(crate) fn verify_tag(
    algorithm: MacAlgorithm,
    key: &crypto_hmac::HmacKey,
    message: &[u8],
    tag: &[u8],
) -> Result<(), OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::MacVerify);
    // A cleared key must fail before tag parsing, even for malformed tags.
    if key.as_bytes().is_empty() {
        return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_KEY);
    }
    crypto_hmac::verify(algorithm, key, message, tag)
}

#[cfg(not(all(feature = "hmac", any(feature = "native", feature = "wasm"))))]
fn unsupported_mac<T>() -> Result<T, OperationError> {
    Err(crypto_core::CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
}
