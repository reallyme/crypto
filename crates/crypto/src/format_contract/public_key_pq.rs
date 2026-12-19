// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Delegates preserve each PQ leaf's public-key validation policy.

use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoPublicKeyFormatResult, PublicKeyFormatOperation,
};

#[cfg(all(feature = "ml-dsa-44", any(feature = "native", feature = "wasm")))]
pub(super) fn ml_dsa_44(
    operation: PublicKeyFormatOperation,
    public_key: &[u8],
) -> Result<CryptoPublicKeyFormatResult, CryptoError> {
    match operation {
        PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_ENCODE
        | PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_DECODE
        | PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_ASSERT => super::encoded(
            crate::operations::key_encoding::validate_ml_dsa_44_public_key(public_key)?,
        ),
        _ => Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
    }
}

#[cfg(all(feature = "ml-dsa-65", any(feature = "native", feature = "wasm")))]
pub(super) fn ml_dsa_65(
    operation: PublicKeyFormatOperation,
    public_key: &[u8],
) -> Result<CryptoPublicKeyFormatResult, CryptoError> {
    match operation {
        PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_ENCODE
        | PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_DECODE
        | PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_ASSERT => super::encoded(
            crate::operations::key_encoding::validate_ml_dsa_65_public_key(public_key)?,
        ),
        _ => Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
    }
}

#[cfg(all(feature = "ml-dsa-87", any(feature = "native", feature = "wasm")))]
pub(super) fn ml_dsa_87(
    operation: PublicKeyFormatOperation,
    public_key: &[u8],
) -> Result<CryptoPublicKeyFormatResult, CryptoError> {
    match operation {
        PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_ENCODE
        | PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_DECODE
        | PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_ASSERT => super::encoded(
            crate::operations::key_encoding::validate_ml_dsa_87_public_key(public_key)?,
        ),
        _ => Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
    }
}

#[cfg(all(feature = "ml-kem-512", any(feature = "native", feature = "wasm")))]
pub(super) fn ml_kem_512(
    operation: PublicKeyFormatOperation,
    public_key: &[u8],
) -> Result<CryptoPublicKeyFormatResult, CryptoError> {
    match operation {
        PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_ENCODE
        | PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_DECODE
        | PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_ASSERT => super::encoded(
            crate::operations::key_encoding::validate_ml_kem_512_public_key(public_key)?,
        ),
        _ => Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
    }
}

#[cfg(all(feature = "ml-kem-768", any(feature = "native", feature = "wasm")))]
pub(super) fn ml_kem_768(
    operation: PublicKeyFormatOperation,
    public_key: &[u8],
) -> Result<CryptoPublicKeyFormatResult, CryptoError> {
    match operation {
        PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_ENCODE
        | PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_DECODE
        | PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_ASSERT => super::encoded(
            crate::operations::key_encoding::validate_ml_kem_768_public_key(public_key)?,
        ),
        _ => Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
    }
}

#[cfg(all(feature = "ml-kem-1024", any(feature = "native", feature = "wasm")))]
pub(super) fn ml_kem_1024(
    operation: PublicKeyFormatOperation,
    public_key: &[u8],
) -> Result<CryptoPublicKeyFormatResult, CryptoError> {
    match operation {
        PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_ENCODE
        | PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_DECODE
        | PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_ASSERT => super::encoded(
            crate::operations::key_encoding::validate_ml_kem_1024_public_key(public_key)?,
        ),
        _ => Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
    }
}

#[cfg(all(feature = "slh-dsa", any(feature = "native", feature = "wasm")))]
pub(super) fn slh_dsa(
    algorithm: crypto_core::Algorithm,
    operation: PublicKeyFormatOperation,
    public_key: &[u8],
) -> Result<CryptoPublicKeyFormatResult, CryptoError> {
    match operation {
        PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_ENCODE
        | PublicKeyFormatOperation::PUBLIC_KEY_FORMAT_OPERATION_DECODE => super::encoded(
            crate::operations::key_encoding::validate_slh_dsa_public_key(algorithm, public_key)?,
        ),
        _ => Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM),
    }
}
