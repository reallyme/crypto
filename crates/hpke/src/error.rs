// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "backend-native")]

//! Translate backend failures at the operation that gives them meaning.
//! Receiver authentication and export setup have distinct failure policies.

use crate::CryptoError;

#[cfg(any(
    feature = "aead-aes128-gcm",
    feature = "aead-aes256-gcm",
    feature = "aead-chacha20-poly1305"
))]
pub(super) fn sender_setup(error: hpke::HpkeError) -> CryptoError {
    match error {
        hpke::HpkeError::ValidationError | hpke::HpkeError::IncorrectInputLength(_, _) => {
            CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY
        }
        hpke::HpkeError::InvalidPskBundle => CryptoError::PRIMITIVE_INVALID_PARAMETER,
        hpke::HpkeError::EncapError
        | hpke::HpkeError::DecapError
        | hpke::HpkeError::KdfOutputTooLong
        | hpke::HpkeError::MessageLimitReached
        | hpke::HpkeError::OpenError
        | hpke::HpkeError::SealError => CryptoError::BACKEND_INTERNAL,
    }
}

pub(super) fn export(error: hpke::HpkeError) -> CryptoError {
    match error {
        hpke::HpkeError::KdfOutputTooLong => CryptoError::PRIMITIVE_INVALID_LENGTH,
        hpke::HpkeError::ValidationError
        | hpke::HpkeError::IncorrectInputLength(_, _)
        | hpke::HpkeError::InvalidPskBundle
        | hpke::HpkeError::DecapError
        | hpke::HpkeError::EncapError
        | hpke::HpkeError::MessageLimitReached
        | hpke::HpkeError::OpenError
        | hpke::HpkeError::SealError => CryptoError::BACKEND_INTERNAL,
    }
}

#[cfg(test)]
#[path = "error_tests.rs"]
mod tests;
