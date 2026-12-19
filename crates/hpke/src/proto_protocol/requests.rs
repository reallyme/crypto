// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Borrow validated request fields from the clearing protobuf owner. The
//! lifetime prevents use after release and excludes mutation while borrowed.

use crate::validation::{
    require_export_suite, require_sealing_suite, validate_ciphertext, validate_encapsulated_key,
    validate_export_length, validate_key_schedule_inputs, validate_private_key,
    validate_psk_schedule, validate_public_key,
};
use crate::{
    CryptoError, HpkeOpenRequest, HpkePskIdRef, HpkePskOpenRequest, HpkePskRef, HpkePskSealRequest,
    HpkeReceiverExportRequest, HpkeSealRequest, HpkeSenderExportRequest, HpkeSuite,
};
use buffa::MessageField;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_algorithm_identifier::Algorithm, CryptoAlgorithmIdentifier,
    CryptoHpkeOpenRequest, CryptoHpkePskOpenRequest, CryptoHpkePskSealRequest,
    CryptoHpkeReceiverExportRequest, CryptoHpkeSealRequest, CryptoHpkeSenderExportRequest,
    HpkeSuiteIdentifier,
};

impl<'a> TryFrom<&'a CryptoHpkeSealRequest> for HpkeSealRequest<'a> {
    type Error = CryptoError;
    fn try_from(value: &'a CryptoHpkeSealRequest) -> Result<Self, Self::Error> {
        let suite = read_algorithm(value.algorithm.as_option())?;
        require_sealing_suite(suite)?;
        validate_public_key(suite, &value.recipient_public_key)?;
        validate_key_schedule_inputs(suite.kdf, &value.info, &[])?;
        check_length(&value.recipient_public_key)?;
        check_length(&value.info)?;
        check_length(&value.aad)?;
        check_length(&value.plaintext)?;
        Ok(Self {
            suite,
            recipient_public_key: &value.recipient_public_key,
            info: &value.info,
            aad: &value.aad,
            plaintext: &value.plaintext,
        })
    }
}
impl TryFrom<&HpkeSealRequest<'_>> for CryptoHpkeSealRequest {
    type Error = CryptoError;
    // Install the final clearing DTO before copying any request bytes.
    #[allow(clippy::field_reassign_with_default)]
    fn try_from(value: &HpkeSealRequest<'_>) -> Result<Self, Self::Error> {
        check_length(value.recipient_public_key)?;
        check_length(value.info)?;
        check_length(value.aad)?;
        check_length(value.plaintext)?;
        let mut output = Self::default();
        output.algorithm = MessageField::some(write_algorithm(value.suite)?);
        copy_into(&mut output.recipient_public_key, value.recipient_public_key)?;
        copy_into(&mut output.info, value.info)?;
        copy_into(&mut output.aad, value.aad)?;
        copy_into(&mut output.plaintext, value.plaintext)?;
        Ok(output)
    }
}

impl<'a> TryFrom<&'a CryptoHpkeOpenRequest> for HpkeOpenRequest<'a> {
    type Error = CryptoError;
    fn try_from(value: &'a CryptoHpkeOpenRequest) -> Result<Self, Self::Error> {
        let suite = read_algorithm(value.algorithm.as_option())?;
        require_sealing_suite(suite)?;
        validate_encapsulated_key(suite, &value.encapsulated_key)?;
        validate_private_key(suite, &value.recipient_secret_key)?;
        validate_ciphertext(suite, &value.ciphertext)?;
        validate_key_schedule_inputs(suite.kdf, &value.info, &[])?;
        check_length(&value.recipient_secret_key)?;
        check_length(&value.encapsulated_key)?;
        check_length(&value.info)?;
        check_length(&value.aad)?;
        check_length(&value.ciphertext)?;
        Ok(Self {
            suite,
            recipient_private_key: &value.recipient_secret_key,
            encapsulated_key: &value.encapsulated_key,
            info: &value.info,
            aad: &value.aad,
            ciphertext: &value.ciphertext,
        })
    }
}
impl TryFrom<&HpkeOpenRequest<'_>> for CryptoHpkeOpenRequest {
    type Error = CryptoError;
    // Install the final clearing DTO before copying any request bytes.
    #[allow(clippy::field_reassign_with_default)]
    fn try_from(value: &HpkeOpenRequest<'_>) -> Result<Self, Self::Error> {
        check_length(value.recipient_private_key)?;
        check_length(value.encapsulated_key)?;
        check_length(value.info)?;
        check_length(value.aad)?;
        check_length(value.ciphertext)?;
        let mut output = Self::default();
        output.algorithm = MessageField::some(write_algorithm(value.suite)?);
        copy_into(
            &mut output.recipient_secret_key,
            value.recipient_private_key,
        )?;
        copy_into(&mut output.encapsulated_key, value.encapsulated_key)?;
        copy_into(&mut output.info, value.info)?;
        copy_into(&mut output.aad, value.aad)?;
        copy_into(&mut output.ciphertext, value.ciphertext)?;
        Ok(output)
    }
}

// Both one-shot and split setup must admit the same pair of borrowed fields.
// Keep the wire length checks here so native callers retain their own limits.
pub(super) fn borrow_psk<'a>(
    suite: HpkeSuite,
    info: &[u8],
    secret: &'a [u8],
    identifier: &'a [u8],
) -> Result<(HpkePskRef<'a>, HpkePskIdRef<'a>), CryptoError> {
    let psk = HpkePskRef::new(secret)?;
    let psk_id = HpkePskIdRef::new(identifier)?;
    validate_psk_schedule(suite.kdf, info, &psk, &psk_id)?;
    check_length(secret)?;
    check_length(identifier)?;
    Ok((psk, psk_id))
}

impl<'a> TryFrom<&'a CryptoHpkePskSealRequest> for HpkePskSealRequest<'a> {
    type Error = CryptoError;
    fn try_from(value: &'a CryptoHpkePskSealRequest) -> Result<Self, Self::Error> {
        let suite = read_algorithm(value.algorithm.as_option())?;
        require_sealing_suite(suite)?;
        validate_public_key(suite, &value.recipient_public_key)?;
        borrow_psk(suite, &value.info, &value.psk, &value.psk_id)?;
        check_length(&value.recipient_public_key)?;
        check_length(&value.info)?;
        check_length(&value.aad)?;
        check_length(&value.plaintext)?;
        Ok(Self {
            suite,
            recipient_public_key: &value.recipient_public_key,
            info: &value.info,
            aad: &value.aad,
            plaintext: &value.plaintext,
            psk: &value.psk,
            psk_id: &value.psk_id,
        })
    }
}
impl TryFrom<&HpkePskSealRequest<'_>> for CryptoHpkePskSealRequest {
    type Error = CryptoError;
    // Install the final clearing DTO before copying any request bytes.
    #[allow(clippy::field_reassign_with_default)]
    fn try_from(value: &HpkePskSealRequest<'_>) -> Result<Self, Self::Error> {
        check_length(value.recipient_public_key)?;
        check_length(value.info)?;
        check_length(value.aad)?;
        check_length(value.plaintext)?;
        check_length(value.psk)?;
        check_length(value.psk_id)?;
        let mut output = Self::default();
        output.algorithm = MessageField::some(write_algorithm(value.suite)?);
        copy_into(&mut output.recipient_public_key, value.recipient_public_key)?;
        copy_into(&mut output.info, value.info)?;
        copy_into(&mut output.aad, value.aad)?;
        copy_into(&mut output.plaintext, value.plaintext)?;
        copy_into(&mut output.psk, value.psk)?;
        copy_into(&mut output.psk_id, value.psk_id)?;
        Ok(output)
    }
}

impl<'a> TryFrom<&'a CryptoHpkePskOpenRequest> for HpkePskOpenRequest<'a> {
    type Error = CryptoError;
    fn try_from(value: &'a CryptoHpkePskOpenRequest) -> Result<Self, Self::Error> {
        let suite = read_algorithm(value.algorithm.as_option())?;
        require_sealing_suite(suite)?;
        validate_encapsulated_key(suite, &value.encapsulated_key)?;
        validate_private_key(suite, &value.recipient_secret_key)?;
        validate_ciphertext(suite, &value.ciphertext)?;
        borrow_psk(suite, &value.info, &value.psk, &value.psk_id)?;
        check_length(&value.recipient_secret_key)?;
        check_length(&value.encapsulated_key)?;
        check_length(&value.info)?;
        check_length(&value.aad)?;
        check_length(&value.ciphertext)?;
        Ok(Self {
            suite,
            recipient_private_key: &value.recipient_secret_key,
            encapsulated_key: &value.encapsulated_key,
            info: &value.info,
            aad: &value.aad,
            ciphertext: &value.ciphertext,
            psk: &value.psk,
            psk_id: &value.psk_id,
        })
    }
}
impl TryFrom<&HpkePskOpenRequest<'_>> for CryptoHpkePskOpenRequest {
    type Error = CryptoError;
    // Install the final clearing DTO before copying any request bytes.
    #[allow(clippy::field_reassign_with_default)]
    fn try_from(value: &HpkePskOpenRequest<'_>) -> Result<Self, Self::Error> {
        check_length(value.recipient_private_key)?;
        check_length(value.encapsulated_key)?;
        check_length(value.info)?;
        check_length(value.aad)?;
        check_length(value.ciphertext)?;
        check_length(value.psk)?;
        check_length(value.psk_id)?;
        let mut output = Self::default();
        output.algorithm = MessageField::some(write_algorithm(value.suite)?);
        copy_into(
            &mut output.recipient_secret_key,
            value.recipient_private_key,
        )?;
        copy_into(&mut output.encapsulated_key, value.encapsulated_key)?;
        copy_into(&mut output.info, value.info)?;
        copy_into(&mut output.aad, value.aad)?;
        copy_into(&mut output.ciphertext, value.ciphertext)?;
        copy_into(&mut output.psk, value.psk)?;
        copy_into(&mut output.psk_id, value.psk_id)?;
        Ok(output)
    }
}

impl<'a> TryFrom<&'a CryptoHpkeSenderExportRequest> for HpkeSenderExportRequest<'a> {
    type Error = CryptoError;
    fn try_from(value: &'a CryptoHpkeSenderExportRequest) -> Result<Self, Self::Error> {
        let suite = read_algorithm(value.algorithm.as_option())?;
        require_export_suite(suite)?;
        validate_public_key(suite, &value.recipient_public_key)?;
        validate_key_schedule_inputs(suite.kdf, &value.info, &[])?;
        let output_length = usize::try_from(value.output_length)
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
        validate_export_length(suite, output_length)?;
        check_length(&value.recipient_public_key)?;
        check_length(&value.info)?;
        check_length(&value.exporter_context)?;
        Ok(Self {
            suite,
            recipient_public_key: &value.recipient_public_key,
            info: &value.info,
            exporter_context: &value.exporter_context,
            output_length,
        })
    }
}
impl TryFrom<&HpkeSenderExportRequest<'_>> for CryptoHpkeSenderExportRequest {
    type Error = CryptoError;
    // Install the final clearing DTO before copying any request bytes.
    #[allow(clippy::field_reassign_with_default)]
    fn try_from(value: &HpkeSenderExportRequest<'_>) -> Result<Self, Self::Error> {
        check_length(value.recipient_public_key)?;
        check_length(value.info)?;
        check_length(value.exporter_context)?;
        let output_length = u32::try_from(value.output_length)
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
        let mut output = Self::default();
        output.algorithm = MessageField::some(write_algorithm(value.suite)?);
        copy_into(&mut output.recipient_public_key, value.recipient_public_key)?;
        copy_into(&mut output.info, value.info)?;
        copy_into(&mut output.exporter_context, value.exporter_context)?;
        output.output_length = output_length;
        Ok(output)
    }
}

impl<'a> TryFrom<&'a CryptoHpkeReceiverExportRequest> for HpkeReceiverExportRequest<'a> {
    type Error = CryptoError;
    fn try_from(value: &'a CryptoHpkeReceiverExportRequest) -> Result<Self, Self::Error> {
        let suite = read_algorithm(value.algorithm.as_option())?;
        require_export_suite(suite)?;
        validate_encapsulated_key(suite, &value.encapsulated_key)?;
        validate_private_key(suite, &value.recipient_secret_key)?;
        validate_key_schedule_inputs(suite.kdf, &value.info, &[])?;
        let output_length = usize::try_from(value.output_length)
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
        validate_export_length(suite, output_length)?;
        check_length(&value.recipient_secret_key)?;
        check_length(&value.encapsulated_key)?;
        check_length(&value.info)?;
        check_length(&value.exporter_context)?;
        Ok(Self {
            suite,
            recipient_private_key: &value.recipient_secret_key,
            encapsulated_key: &value.encapsulated_key,
            info: &value.info,
            exporter_context: &value.exporter_context,
            output_length,
        })
    }
}
impl TryFrom<&HpkeReceiverExportRequest<'_>> for CryptoHpkeReceiverExportRequest {
    type Error = CryptoError;
    // Install the final clearing DTO before copying any request bytes.
    #[allow(clippy::field_reassign_with_default)]
    fn try_from(value: &HpkeReceiverExportRequest<'_>) -> Result<Self, Self::Error> {
        check_length(value.recipient_private_key)?;
        check_length(value.encapsulated_key)?;
        check_length(value.info)?;
        check_length(value.exporter_context)?;
        let output_length = u32::try_from(value.output_length)
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
        let mut output = Self::default();
        output.algorithm = MessageField::some(write_algorithm(value.suite)?);
        copy_into(
            &mut output.recipient_secret_key,
            value.recipient_private_key,
        )?;
        copy_into(&mut output.encapsulated_key, value.encapsulated_key)?;
        copy_into(&mut output.info, value.info)?;
        copy_into(&mut output.exporter_context, value.exporter_context)?;
        output.output_length = output_length;
        Ok(output)
    }
}

pub(super) fn read_algorithm(
    value: Option<&CryptoAlgorithmIdentifier>,
) -> Result<HpkeSuite, CryptoError> {
    let value = value.ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    match value.algorithm.as_ref() {
        Some(Algorithm::HpkeSuite(suite)) => HpkeSuite::try_from(suite.as_ref()),
        _ => Err(CryptoError::PRIMITIVE_INVALID_PARAMETER),
    }
}
pub(super) fn write_algorithm(suite: HpkeSuite) -> Result<CryptoAlgorithmIdentifier, CryptoError> {
    Ok(CryptoAlgorithmIdentifier {
        algorithm: Some(Algorithm::HpkeSuite(Box::new(
            HpkeSuiteIdentifier::try_from(suite)?,
        ))),
    })
}
pub(super) fn check_length(bytes: &[u8]) -> Result<(), CryptoError> {
    u32::try_from(bytes.len())
        .map(|_| ())
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)
}
/// Copies one field through its final clearing owner, with fallible allocation.
pub(super) fn copy_into(
    output: &mut crypto_proto::SecretBytes,
    bytes: &[u8],
) -> Result<(), CryptoError> {
    check_length(bytes)?;
    if !output.is_empty() {
        return Err(CryptoError::BACKEND_INVALID_STATE);
    }
    output
        .extend_from_slice(bytes)
        .map_err(|_| CryptoError::BACKEND_INTERNAL)
}
