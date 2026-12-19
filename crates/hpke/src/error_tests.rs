// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::CryptoError;
use hpke::HpkeError;

#[test]
fn export_rejects_excessive_output_without_exposing_backend_failures() {
    assert_eq!(
        super::export(HpkeError::KdfOutputTooLong),
        CryptoError::PRIMITIVE_INVALID_LENGTH
    );
    for failure in [
        HpkeError::ValidationError,
        HpkeError::IncorrectInputLength(1, 2),
        HpkeError::InvalidPskBundle,
        HpkeError::DecapError,
        HpkeError::EncapError,
        HpkeError::MessageLimitReached,
        HpkeError::OpenError,
        HpkeError::SealError,
    ] {
        assert_eq!(super::export(failure), CryptoError::BACKEND_INTERNAL);
    }
}

#[cfg(any(
    feature = "aead-aes128-gcm",
    feature = "aead-aes256-gcm",
    feature = "aead-chacha20-poly1305"
))]
#[test]
fn sender_preserves_key_and_parameter_failures() {
    for failure in [
        HpkeError::ValidationError,
        HpkeError::IncorrectInputLength(1, 2),
    ] {
        assert_eq!(
            super::sender_setup(failure),
            CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY
        );
    }
    assert_eq!(
        super::sender_setup(HpkeError::InvalidPskBundle),
        CryptoError::PRIMITIVE_INVALID_PARAMETER
    );
    for failure in [
        HpkeError::KdfOutputTooLong,
        HpkeError::DecapError,
        HpkeError::EncapError,
        HpkeError::MessageLimitReached,
        HpkeError::OpenError,
        HpkeError::SealError,
    ] {
        assert_eq!(super::sender_setup(failure), CryptoError::BACKEND_INTERNAL);
    }
}
