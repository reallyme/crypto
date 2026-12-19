// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Setup returns the existing opaque native owners, never serialized state.

use super::requests::{check_length, copy_into};
use crate::validation::{
    require_sealing_suite, validate_encapsulated_key, validate_key_schedule_inputs,
    validate_private_key, validate_psk, validate_public_key,
};
use crate::{
    HpkeError, HpkePskIdRef, HpkePskReceiverSetupRequest, HpkePskRef, HpkePskSenderSetupOutput,
    HpkePskSenderSetupRequest, HpkeReceiverContext, HpkeSuite,
};
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoHpkePskReceiverSetupRequest, CryptoHpkePskReceiverSetupResult,
    CryptoHpkePskSenderSetupRequest, CryptoHpkePskSenderSetupResult,
};

impl<'a> TryFrom<&'a CryptoHpkePskSenderSetupRequest> for HpkePskSenderSetupRequest<'a> {
    type Error = HpkeError;
    fn try_from(value: &'a CryptoHpkePskSenderSetupRequest) -> Result<Self, Self::Error> {
        let suite = HpkeSuite::try_from(
            value
                .suite
                .as_option()
                .ok_or(HpkeError::PRIMITIVE_INVALID_PARAMETER)?,
        )?;
        require_sealing_suite(suite)?;
        validate_public_key(suite, &value.recipient_public_key)?;
        validate_psk(suite.kdf, &value.psk, &value.psk_id)?;
        validate_key_schedule_inputs(suite.kdf, &value.info, &value.psk_id)?;
        check_length(&value.recipient_public_key)?;
        check_length(&value.info)?;
        check_length(&value.psk)?;
        check_length(&value.psk_id)?;
        Ok(Self {
            suite,
            recipient_public_key: &value.recipient_public_key,
            info: &value.info,
            psk: HpkePskRef::new(&value.psk)?,
            psk_id: HpkePskIdRef::new(&value.psk_id)?,
        })
    }
}
impl From<&HpkePskSenderSetupOutput> for CryptoHpkePskSenderSetupResult {
    fn from(value: &HpkePskSenderSetupOutput) -> Self {
        Self {
            encapsulated_key: value.encapsulated_key.to_vec().into(),
        }
    }
}

impl<'a> TryFrom<&'a CryptoHpkePskReceiverSetupRequest> for HpkePskReceiverSetupRequest<'a> {
    type Error = HpkeError;
    fn try_from(value: &'a CryptoHpkePskReceiverSetupRequest) -> Result<Self, Self::Error> {
        let suite = HpkeSuite::try_from(
            value
                .suite
                .as_option()
                .ok_or(HpkeError::PRIMITIVE_INVALID_PARAMETER)?,
        )?;
        require_sealing_suite(suite)?;
        validate_encapsulated_key(suite, &value.encapsulated_key)?;
        validate_private_key(suite, &value.recipient_private_key)?;
        validate_psk(suite.kdf, &value.psk, &value.psk_id)?;
        validate_key_schedule_inputs(suite.kdf, &value.info, &value.psk_id)?;
        check_length(&value.encapsulated_key)?;
        check_length(&value.recipient_private_key)?;
        check_length(&value.info)?;
        check_length(&value.psk)?;
        check_length(&value.psk_id)?;
        Ok(Self {
            suite,
            encapsulated_key: &value.encapsulated_key,
            recipient_private_key: &value.recipient_private_key,
            info: &value.info,
            psk: HpkePskRef::new(&value.psk)?,
            psk_id: HpkePskIdRef::new(&value.psk_id)?,
        })
    }
}

/// Produces public acknowledgement without exporting any live receiver state.
pub fn receiver_setup_public_result(
    _context: &HpkeReceiverContext,
) -> CryptoHpkePskReceiverSetupResult {
    CryptoHpkePskReceiverSetupResult::default()
}

impl TryFrom<&HpkePskSenderSetupRequest<'_>> for CryptoHpkePskSenderSetupRequest {
    type Error = HpkeError;
    // Establish the final clearing owner before copying any setup material.
    #[allow(clippy::field_reassign_with_default)]
    fn try_from(value: &HpkePskSenderSetupRequest<'_>) -> Result<Self, Self::Error> {
        for bytes in [
            value.recipient_public_key,
            value.info,
            value.psk.as_slice(),
            value.psk_id.as_slice(),
        ] {
            super::requests::check_length(bytes)?;
        }
        let mut output = Self::default();
        output.suite = buffa::MessageField::some(
            crypto_proto::generated::proto::reallyme::crypto::v1::HpkeSuiteIdentifier::try_from(
                value.suite,
            )?,
        );
        copy_into(&mut output.recipient_public_key, value.recipient_public_key)?;
        copy_into(&mut output.info, value.info)?;
        copy_into(&mut output.psk, value.psk.as_slice())?;
        copy_into(&mut output.psk_id, value.psk_id.as_slice())?;
        Ok(output)
    }
}
impl TryFrom<&HpkePskReceiverSetupRequest<'_>> for CryptoHpkePskReceiverSetupRequest {
    type Error = HpkeError;
    // Establish the final clearing owner before copying any setup material.
    #[allow(clippy::field_reassign_with_default)]
    fn try_from(value: &HpkePskReceiverSetupRequest<'_>) -> Result<Self, Self::Error> {
        for bytes in [
            value.encapsulated_key,
            value.recipient_private_key,
            value.info,
            value.psk.as_slice(),
            value.psk_id.as_slice(),
        ] {
            super::requests::check_length(bytes)?;
        }
        let mut output = Self::default();
        output.suite = buffa::MessageField::some(
            crypto_proto::generated::proto::reallyme::crypto::v1::HpkeSuiteIdentifier::try_from(
                value.suite,
            )?,
        );
        copy_into(&mut output.encapsulated_key, value.encapsulated_key)?;
        copy_into(
            &mut output.recipient_private_key,
            value.recipient_private_key,
        )?;
        copy_into(&mut output.info, value.info)?;
        copy_into(&mut output.psk, value.psk.as_slice())?;
        copy_into(&mut output.psk_id, value.psk_id.as_slice())?;
        Ok(output)
    }
}
