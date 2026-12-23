// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(all(feature = "proto", feature = "test-vectors"))]

//! Standalone deterministic conformance inputs, never serialized live contexts.
//! Existing test-vectors features and native validation remain authoritative.

use crate::{
    CryptoError, HpkeDerandPskSenderSetupRequest, HpkeDerandSealRequest,
    HpkeDerandSenderExportRequest, HpkePskIdRef, HpkePskRef, HpkeSenderContext, HpkeSuite,
};
use buffa::MessageField;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_algorithm_identifier::Algorithm, CryptoAlgorithmIdentifier,
    CryptoHpkeBaseSealConformanceRequest, CryptoHpkePskSenderSetupConformanceRequest,
    CryptoHpkePskSenderSetupResult, CryptoHpkeSealedMessage,
    CryptoHpkeSenderExportConformanceRequest, CryptoHpkeSenderExportResult, HpkeSuiteIdentifier,
};

include!("gen/proto_conformance_signatures.rs");

/// Seal with exactly the supplied KEM randomness and complete suite identity.
/// Empty/binary info, AAD and plaintext remain unchanged.
pub fn seal_base(
    request: &CryptoHpkeBaseSealConformanceRequest,
) -> Result<CryptoHpkeSealedMessage, CryptoError> {
    let native = HpkeDerandSealRequest::try_from(request)?;
    let sealed = crate::seal_base_derand(&native)?;
    // Transfer both allocations to wiping fields before the fallible suite conversion.
    Ok(CryptoHpkeSealedMessage {
        encapsulated_key: sealed.encapsulated_key.into(),
        ciphertext: sealed.ciphertext.into(),
        algorithm: MessageField::some(identifier(native.suite)?),
    })
}

/// Export with exact caller-provided setup randomness and exporter context.
/// The exporter allocation moves directly into the guarded result.
pub fn sender_export(
    request: &CryptoHpkeSenderExportConformanceRequest,
) -> Result<CryptoHpkeSenderExportResult, CryptoError> {
    let native = HpkeDerandSenderExportRequest::try_from(request)?;
    let mut exported = crate::sender_export_derand(&native)?;
    Ok(CryptoHpkeSenderExportResult {
        encapsulated_key: core::mem::take(&mut exported.encapsulated_key).into(),
        exporter_secret: exported.into_exporter_secret().into(),
        algorithm: MessageField::some(identifier(native.suite)?),
    })
}

/// Return the existing non-serializable sender context and its public descriptor.
/// Every call performs existing native setup; no reset or context import exists.
pub fn setup_sender_psk(
    request: &CryptoHpkePskSenderSetupConformanceRequest,
) -> Result<(HpkeSenderContext, CryptoHpkePskSenderSetupResult), CryptoError> {
    let native = HpkeDerandPskSenderSetupRequest::try_from(request)?;
    let setup = crate::setup_sender_psk_derand(&native)?;
    let output = CryptoHpkePskSenderSetupResult {
        encapsulated_key: setup.encapsulated_key.into(),
    };
    Ok((setup.context, output))
}

fn suite(value: Option<&HpkeSuiteIdentifier>) -> Result<HpkeSuite, CryptoError> {
    HpkeSuite::try_from(value.ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?)
}
fn identifier(value: HpkeSuite) -> Result<CryptoAlgorithmIdentifier, CryptoError> {
    Ok(CryptoAlgorithmIdentifier {
        algorithm: Some(Algorithm::HpkeSuite(Box::new(
            HpkeSuiteIdentifier::try_from(value)?,
        ))),
    })
}
