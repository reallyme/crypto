// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fixed Base-mode requests borrow the non-exportable native recipient owner.

use super::requests::{check_length, copy_into};
use crate::base_p256::{
    self, P256BasePlaintext, P256BaseSealed, P256RecipientKey, INFO_MAX_LEN, PLAINTEXT_MAX_LEN,
    PUBLIC_KEY_LEN, TAG_LEN,
};
use crate::{CryptoError, HPKE_DHKEM_P256_HKDF_SHA256_AES128GCM};
use buffa::MessageField;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoHpkeP256BaseCapabilities, CryptoHpkeP256BaseOpenRequest, CryptoHpkeP256BaseOpenResult,
    CryptoHpkeP256BaseSealRequest, CryptoHpkeP256BaseSealedResult, HpkeSuiteIdentifier,
};

const UNCOMPRESSED_POINT_PREFIX: u8 =
    crypto_core::contract_constants::hpke_internal::UNCOMPRESSED_POINT_PREFIX;

include!("../gen/proto_protocol/base_calls.rs");

impl<'a> TryFrom<&'a CryptoHpkeP256BaseSealRequest> for P256BaseSealInputs<'a> {
    type Error = CryptoError;
    fn try_from(value: &'a CryptoHpkeP256BaseSealRequest) -> Result<Self, Self::Error> {
        check_bounds(&value.info, value.plaintext.len())?;
        check_point_shape(
            &value.recipient_public_key,
            CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY,
        )?;
        Ok(Self(value))
    }
}
impl<'a> TryFrom<&'a CryptoHpkeP256BaseOpenRequest> for P256BaseOpenInputs<'a> {
    type Error = CryptoError;
    fn try_from(value: &'a CryptoHpkeP256BaseOpenRequest) -> Result<Self, Self::Error> {
        let plaintext_length = value
            .ciphertext
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(CryptoError::PRIMITIVE_MALFORMED_CIPHERTEXT)?;
        check_bounds(&value.info, plaintext_length)?;
        check_point_shape(
            &value.encapsulated_key,
            CryptoError::PRIMITIVE_MALFORMED_CIPHERTEXT,
        )?;
        Ok(Self(value))
    }
}
impl TryFrom<&P256BaseSealed> for CryptoHpkeP256BaseSealedResult {
    type Error = CryptoError;
    // Install the final clearing result before either copied byte field.
    #[allow(clippy::field_reassign_with_default)]
    fn try_from(value: &P256BaseSealed) -> Result<Self, Self::Error> {
        check_length(&value.ciphertext)?;
        let mut output = Self::default();
        copy_into(&mut output.encapsulated_key, &value.enc)?;
        copy_into(&mut output.ciphertext, &value.ciphertext)?;
        Ok(output)
    }
}
impl TryFrom<P256BasePlaintext> for CryptoHpkeP256BaseOpenResult {
    type Error = CryptoError;
    fn try_from(value: P256BasePlaintext) -> Result<Self, Self::Error> {
        check_length(value.as_slice())?;
        Ok(Self {
            plaintext: value.into_guarded().into(),
        })
    }
}
fn check_bounds(info: &[u8], plaintext_length: usize) -> Result<(), CryptoError> {
    if info.len() > INFO_MAX_LEN || plaintext_length > PLAINTEXT_MAX_LEN {
        Err(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)
    } else {
        Ok(())
    }
}
fn check_point_shape(value: &[u8], error: CryptoError) -> Result<(), CryptoError> {
    if value.len() != PUBLIC_KEY_LEN || value.first() != Some(&UNCOMPRESSED_POINT_PREFIX) {
        Err(error)
    } else {
        Ok(())
    }
}
