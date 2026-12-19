// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests for generated protobuf bindings.

#![cfg(feature = "generated")]
#![allow(missing_docs)]

use buffa::{EnumValue, Enumeration, Message};
use reallyme_crypto_proto::generated::{
    proto::reallyme::crypto::v1::{
        __buffa::oneof::{
            crypto_algorithm_identifier::Algorithm, crypto_error::Error as CryptoErrorBranch,
            crypto_operation_response::Outcome as CryptoOperationOutcome,
            crypto_operation_result::Result as CryptoOperationResultBranch,
        },
        AeadAlgorithm, CryptoAeadSealRequest, CryptoAlgorithmIdentifier, CryptoBackendError,
        CryptoError, CryptoErrorReason, CryptoHashRequest, CryptoKeyPair,
        CryptoKmac256DeriveRequest, CryptoKmac256DeriveRequestOwnedView,
        CryptoOperationRequestOwnedView, CryptoOperationResponse, CryptoOperationResponseOwnedView,
        CryptoOperationResult, CryptoPrimitiveError, CryptoProviderError, CryptoVerificationResult,
        CryptoVerificationStatus, HashAlgorithm, HpkeAeadId, HpkeKdfId, HpkeKemId,
        HpkeSuiteIdentifier, KdfAlgorithm, KemAlgorithm, KeyAgreementAlgorithm, KeyWrapAlgorithm,
        MacAlgorithm, MulticodecKeyAlgorithm, SignatureAlgorithm,
    },
    CRYPTO_PROTO_PACKAGE,
};
use serde_json::json;

#[derive(Debug, thiserror::Error)]
enum GeneratedJsonTestError {
    #[error("failed to serialize generated proto JSON")]
    Serialize,
    #[error("failed to parse generated proto JSON")]
    Parse,
}

#[test]
fn repeated_secret_fields_keep_protobuf_last_value_wins_semantics() -> Result<(), buffa::DecodeError>
{
    // CryptoAeadSealRequest.key is field 2. A shorter duplicate and then an
    // empty duplicate must still replace the old key after memory cleanup.
    let mut request = CryptoAeadSealRequest::decode_from_slice(&[0x12, 4, 1, 2, 3, 4, 0x12, 1, 9])?;
    assert_eq!(request.key, [9]);
    request.merge_from_slice(&[0x12, 0])?;
    assert!(request.key.is_empty());
    Ok(())
}

fn assert_golden_wire<M>(message: &M, expected: &[u8]) -> Result<(), buffa::DecodeError>
where
    M: Message + Default + PartialEq + core::fmt::Debug,
{
    let encoded = message.encode_to_vec();
    assert_eq!(encoded, expected);

    let mut bytes = expected;
    let decoded = M::decode(&mut bytes)?;
    assert_eq!(&decoded, message);

    Ok(())
}

fn algorithm_identifier(algorithm: Algorithm) -> CryptoAlgorithmIdentifier {
    CryptoAlgorithmIdentifier {
        algorithm: Some(algorithm),
    }
}

#[test]
fn signature_algorithm_enum_value_is_stable() {
    assert_eq!(
        SignatureAlgorithm::SIGNATURE_ALGORITHM_ED25519.to_i32(),
        100
    );
}

#[test]
fn key_wrap_algorithm_enum_values_follow_logical_key_size_order() {
    // These values are the append-only wire contract.
    assert_eq!(
        KeyWrapAlgorithm::KEY_WRAP_ALGORITHM_AES_128_KW.to_i32(),
        100
    );
    assert_eq!(
        KeyWrapAlgorithm::KEY_WRAP_ALGORITHM_AES_192_KW.to_i32(),
        110
    );
    assert_eq!(
        KeyWrapAlgorithm::KEY_WRAP_ALGORITHM_AES_256_KW.to_i32(),
        120
    );
}

#[test]
fn proto_package_names_are_stable() {
    assert_eq!(CRYPTO_PROTO_PACKAGE, "reallyme.crypto.v1");
}

#[test]
fn generated_owned_views_redact_retained_protobuf_buffers() -> Result<(), buffa::DecodeError> {
    let request = CryptoKmac256DeriveRequest {
        algorithm: Default::default(),
        key: vec![251; 32].into(),
        context: vec![252, 253].into(),
        customization: vec![254].into(),
        output_length: 32,
    };
    let view = CryptoKmac256DeriveRequestOwnedView::from_owned(&request)?;
    let debug = format!("{view:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("251"));
    assert!(!debug.contains("252"));
    assert!(!debug.contains("253"));
    assert!(!debug.contains("254"));
    Ok(())
}

#[test]
fn generated_sensitive_views_refuse_serde_serialization() -> Result<(), buffa::DecodeError> {
    let request = CryptoKmac256DeriveRequest {
        algorithm: Default::default(),
        key: vec![251; 32].into(),
        context: vec![252, 253].into(),
        customization: vec![254].into(),
        output_length: 32,
    };
    let owned_view = CryptoKmac256DeriveRequestOwnedView::from_owned(&request)?;

    assert!(serde_json::to_string(owned_view.view()).is_err());
    assert!(serde_json::to_string(&owned_view).is_err());
    Ok(())
}

#[test]
fn guarded_owned_view_applies_crypto_admission_limits() {
    use buffa::{bytes::Bytes, DecodeError, DecodeOptions};
    use reallyme_crypto_proto::wire::MAX_CRYPTO_PROTO_MESSAGE_BYTES;

    // Field 1 contains a hash request. Its nested field 100 is unknown.
    let unknown_nested = Bytes::from_static(&[0x0a, 3, 0xa0, 0x06, 1]);
    let permissive = DecodeOptions::new().with_unknown_field_limit(10);
    assert!(matches!(
        CryptoOperationRequestOwnedView::decode_with_options(unknown_nested, &permissive),
        Err(DecodeError::UnknownFieldLimitExceeded)
    ));
    let too_small = DecodeOptions::new().with_max_message_size(1);
    assert!(matches!(
        CryptoOperationRequestOwnedView::decode_with_options(
            Bytes::from_static(&[0x0a, 0]),
            &too_small
        ),
        Err(DecodeError::MessageTooLarge)
    ));
    let oversized = Bytes::from(vec![0; MAX_CRYPTO_PROTO_MESSAGE_BYTES.saturating_add(1)]);
    let caller_limit = DecodeOptions::new().with_max_message_size(oversized.len());
    assert!(matches!(
        CryptoOperationRequestOwnedView::decode_with_options(oversized, &caller_limit),
        Err(DecodeError::MessageTooLarge)
    ));
}

#[test]
fn generated_operation_response_owners_redact_nested_secret_material(
) -> Result<(), buffa::DecodeError> {
    let response = CryptoOperationResponse {
        outcome: Some(CryptoOperationOutcome::Result(Box::new(
            CryptoOperationResult {
                result: Some(CryptoOperationResultBranch::SignatureGenerateKeyPair(
                    Box::new(CryptoKeyPair {
                        algorithm: Default::default(),
                        public_key: vec![250].into(),
                        secret_key: vec![251, 252, 253].into(),
                    }),
                )),
            },
        ))),
    };

    let response_debug = format!("{response:?}");
    assert!(response_debug.contains("[REDACTED]"));
    assert!(!response_debug.contains("250"));
    assert!(!response_debug.contains("251"));
    assert!(!response_debug.contains("252"));
    assert!(!response_debug.contains("253"));

    let owned_view = CryptoOperationResponseOwnedView::from_owned(&response)?;
    let owned_view_debug = format!("{owned_view:?}");
    assert!(owned_view_debug.contains("<redacted>"));
    assert!(!owned_view_debug.contains("250"));
    assert!(!owned_view_debug.contains("251"));
    assert!(!owned_view_debug.contains("252"));
    assert!(!owned_view_debug.contains("253"));
    assert!(serde_json::to_string(owned_view.view()).is_err());
    assert!(serde_json::to_string(&owned_view).is_err());
    Ok(())
}

#[test]
fn error_reason_enum_values_are_stable() {
    assert_eq!(
        CryptoErrorReason::CRYPTO_ERROR_REASON_PRIMITIVE_VERIFICATION_FAILED.to_i32(),
        121
    );
}

#[test]
fn platform_key_lifecycle_error_reason_values_are_stable() {
    assert_eq!(
        CryptoErrorReason::CRYPTO_ERROR_REASON_PROVIDER_KEY_EXISTS.to_i32(),
        204
    );
    assert_eq!(
        CryptoErrorReason::CRYPTO_ERROR_REASON_PROVIDER_KEY_NOT_FOUND.to_i32(),
        205
    );
    assert_eq!(
        CryptoErrorReason::CRYPTO_ERROR_REASON_PROVIDER_ACCESS_DENIED.to_i32(),
        206
    );
    assert_eq!(
        CryptoErrorReason::CRYPTO_ERROR_REASON_PROVIDER_USER_AUTHENTICATION_REQUIRED.to_i32(),
        207
    );
    assert_eq!(
        CryptoErrorReason::CRYPTO_ERROR_REASON_PROVIDER_USER_CANCELED.to_i32(),
        208
    );
    assert_eq!(
        CryptoErrorReason::CRYPTO_ERROR_REASON_PROVIDER_HARDWARE_UNAVAILABLE.to_i32(),
        209
    );
    assert_eq!(
        CryptoErrorReason::CRYPTO_ERROR_REASON_PROVIDER_HARDWARE_REJECTED_KEY.to_i32(),
        210
    );
}

#[test]
fn operation_response_codec_rejects_absent_semantic_oneofs() {
    let missing_outcome = CryptoOperationResponse::default();
    let missing_outcome_bytes = missing_outcome.encode_to_vec();
    assert!(
        reallyme_crypto_proto::operation_response_wire::decode_operation_response(
            &missing_outcome_bytes,
        )
        .is_err()
    );
    assert!(
        reallyme_crypto_proto::operation_response_wire::encode_operation_response(
            &missing_outcome,
        )
        .is_err()
    );

    let missing_result = CryptoOperationResponse {
        outcome: Some(CryptoOperationOutcome::Result(
            Box::<CryptoOperationResult>::default(),
        )),
    };
    assert!(
        reallyme_crypto_proto::operation_response_wire::decode_operation_response(
            &missing_result.encode_to_vec(),
        )
        .is_err()
    );
    assert!(
        reallyme_crypto_proto::operation_response_wire::encode_operation_response(&missing_result)
            .is_err()
    );

    let malformed_error = CryptoOperationResponse {
        outcome: Some(CryptoOperationOutcome::Error(Box::default())),
    };
    assert!(
        reallyme_crypto_proto::operation_response_wire::decode_operation_response(
            &malformed_error.encode_to_vec(),
        )
        .is_err()
    );
    assert!(
        reallyme_crypto_proto::operation_response_wire::encode_operation_response(&malformed_error)
            .is_err()
    );
}

#[test]
fn response_decoder_keeps_its_envelope_budget_and_rejects_unknown_fields() {
    use reallyme_crypto_proto::operation_response_wire::{
        decode_operation_response, MAX_CRYPTO_OPERATION_RESPONSE_BYTES,
    };
    use reallyme_crypto_proto::wire::CryptoWireError;

    // A present hash result, followed by the same payload with an unknown
    // field inside the result. Unknown fields must be rejected before Buffa
    // discards them, even when the semantic oneofs are present.
    assert!(decode_operation_response(&[0x0a, 2, 0x0a, 0]).is_ok());
    assert_eq!(
        decode_operation_response(&[0x0a, 5, 0x0a, 0, 0xa0, 6, 1]).err(),
        Some(CryptoWireError::malformed_protobuf())
    );
    let bytes = vec![0; MAX_CRYPTO_OPERATION_RESPONSE_BYTES + 1];
    assert_eq!(
        decode_operation_response(&bytes[..MAX_CRYPTO_OPERATION_RESPONSE_BYTES]).err(),
        Some(CryptoWireError::malformed_protobuf())
    );
    assert_eq!(
        decode_operation_response(&bytes)
            .err()
            .map(CryptoWireError::reason),
        Some(CryptoErrorReason::CRYPTO_ERROR_REASON_PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)
    );
}

#[test]
fn operation_response_codec_rejects_inconsistent_verification_status() {
    use buffa::MessageField;
    use reallyme_crypto_proto::operation_response_wire::{
        decode_operation_response, encode_operation_response,
    };
    use reallyme_crypto_proto::wire::CryptoWireError;

    let algorithm = algorithm_identifier(Algorithm::Signature(EnumValue::from(
        SignatureAlgorithm::SIGNATURE_ALGORITHM_ED25519,
    )));
    for status in [
        CryptoVerificationStatus::CRYPTO_VERIFICATION_STATUS_UNSPECIFIED,
        CryptoVerificationStatus::CRYPTO_VERIFICATION_STATUS_ERROR,
    ] {
        for branch in [
            CryptoOperationResultBranch::MacVerify,
            CryptoOperationResultBranch::SignatureVerify,
            CryptoOperationResultBranch::RsaVerify,
        ] {
            let verification = CryptoVerificationResult {
                algorithm: MessageField::some(algorithm.clone()),
                status: EnumValue::from(status),
                error: MessageField::none(),
            };
            let response = CryptoOperationResponse {
                outcome: Some(CryptoOperationOutcome::Result(Box::new(
                    CryptoOperationResult {
                        result: Some(branch(Box::new(verification))),
                    },
                ))),
            };
            assert_eq!(
                encode_operation_response(&response).err(),
                Some(CryptoWireError::malformed_protobuf())
            );
            assert_eq!(
                decode_operation_response(&response.encode_to_vec()).err(),
                Some(CryptoWireError::malformed_protobuf())
            );
        }
    }
}

#[test]
fn crypto_error_oneof_wire_contract_is_stable() -> Result<(), buffa::DecodeError> {
    let primitive = CryptoError {
        error: Some(CryptoErrorBranch::Primitive(Box::new(
            CryptoPrimitiveError {
                reason: EnumValue::from(
                    CryptoErrorReason::CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_SIGNATURE,
                ),
            },
        ))),
    };
    assert_golden_wire(&primitive, &[0x0a, 0x02, 0x08, 0x78])?;

    let provider = CryptoError {
        error: Some(CryptoErrorBranch::Provider(Box::new(CryptoProviderError {
            reason: EnumValue::from(
                CryptoErrorReason::CRYPTO_ERROR_REASON_PROVIDER_UNSUPPORTED_ALGORITHM,
            ),
        }))),
    };
    assert_golden_wire(&provider, &[0x12, 0x03, 0x08, 0xc8, 0x01])?;

    let backend = CryptoError {
        error: Some(CryptoErrorBranch::Backend(Box::new(CryptoBackendError {
            reason: EnumValue::from(CryptoErrorReason::CRYPTO_ERROR_REASON_BACKEND_INTERNAL),
        }))),
    };
    assert_golden_wire(&backend, &[0x1a, 0x03, 0x08, 0xad, 0x02])?;

    Ok(())
}

#[test]
fn algorithm_identifier_oneof_wire_contract_is_stable() -> Result<(), buffa::DecodeError> {
    assert_golden_wire(
        &algorithm_identifier(Algorithm::Signature(EnumValue::from(
            SignatureAlgorithm::SIGNATURE_ALGORITHM_ED25519,
        ))),
        &[0x08, 0x64],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::KeyAgreement(EnumValue::from(
            KeyAgreementAlgorithm::KEY_AGREEMENT_ALGORITHM_X25519,
        ))),
        &[0x10, 0x64],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::Kem(EnumValue::from(
            KemAlgorithm::KEM_ALGORITHM_ML_KEM_768,
        ))),
        &[0x18, 0xf2, 0x07],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::HpkeSuite(Box::new(HpkeSuiteIdentifier {
            kem: EnumValue::from(HpkeKemId::HPKE_KEM_ID_DHKEM_X25519_HKDF_SHA256),
            kdf: EnumValue::from(HpkeKdfId::HPKE_KDF_ID_HKDF_SHA256),
            aead: EnumValue::from(HpkeAeadId::HPKE_AEAD_ID_CHACHA20_POLY1305),
        }))),
        &[0x5a, 0x06, 0x08, 0x20, 0x10, 0x01, 0x18, 0x03],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::Aead(EnumValue::from(
            AeadAlgorithm::AEAD_ALGORITHM_AES_128_GCM,
        ))),
        &[0x28, 0x64],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::Aead(EnumValue::from(
            AeadAlgorithm::AEAD_ALGORITHM_AES_192_GCM,
        ))),
        &[0x28, 0x6e],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::Aead(EnumValue::from(
            AeadAlgorithm::AEAD_ALGORITHM_AES_256_GCM,
        ))),
        &[0x28, 0x78],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::Hash(EnumValue::from(
            HashAlgorithm::HASH_ALGORITHM_SHA2_256,
        ))),
        &[0x30, 0x64],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::Mac(EnumValue::from(
            MacAlgorithm::MAC_ALGORITHM_HMAC_SHA256,
        ))),
        &[0x38, 0x64],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::Mac(EnumValue::from(
            MacAlgorithm::MAC_ALGORITHM_HMAC_SHA384,
        ))),
        &[0x38, 0x6e],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::Kdf(EnumValue::from(
            KdfAlgorithm::KDF_ALGORITHM_HKDF_SHA256,
        ))),
        &[0x40, 0x64],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::Kdf(EnumValue::from(
            KdfAlgorithm::KDF_ALGORITHM_HKDF_SHA384,
        ))),
        &[0x40, 0x6e],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::Kdf(EnumValue::from(
            KdfAlgorithm::KDF_ALGORITHM_HKDF_SHA512,
        ))),
        &[0x40, 0x78],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::Kdf(EnumValue::from(
            KdfAlgorithm::KDF_ALGORITHM_KMAC_256,
        ))),
        &[0x40, 0xf4, 0x03],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::KeyWrap(EnumValue::from(
            KeyWrapAlgorithm::KEY_WRAP_ALGORITHM_AES_128_KW,
        ))),
        &[0x48, 0x64],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::KeyWrap(EnumValue::from(
            KeyWrapAlgorithm::KEY_WRAP_ALGORITHM_AES_192_KW,
        ))),
        &[0x48, 0x6e],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::KeyWrap(EnumValue::from(
            KeyWrapAlgorithm::KEY_WRAP_ALGORITHM_AES_256_KW,
        ))),
        &[0x48, 0x78],
    )?;
    assert_golden_wire(
        &algorithm_identifier(Algorithm::MulticodecKey(EnumValue::from(
            MulticodecKeyAlgorithm::MULTICODEC_KEY_ALGORITHM_ED25519_PUB,
        ))),
        &[0x50, 0x01],
    )?;

    Ok(())
}

#[test]
fn multi_field_crypto_output_wire_contract_is_stable() -> Result<(), buffa::DecodeError> {
    let keypair = CryptoKeyPair {
        algorithm: algorithm_identifier(Algorithm::Kem(EnumValue::from(
            KemAlgorithm::KEM_ALGORITHM_ML_KEM_768,
        )))
        .into(),
        public_key: vec![0x01, 0x02].into(),
        secret_key: vec![0x03, 0x04].into(),
    };

    // Exportable key bytes remain available on the binary wire, but the
    // generic JSON serializer must not copy them into a loggable String.
    assert!(serde_json::to_string(&keypair).is_err());
    let mut different_keypair = keypair.clone();
    assert_eq!(keypair, different_keypair);
    different_keypair.secret_key[0] ^= 1;
    assert_ne!(keypair, different_keypair);

    assert_golden_wire(
        &keypair,
        &[
            0x0a, 0x03, 0x18, 0xf2, 0x07, 0x12, 0x02, 0x01, 0x02, 0x1a, 0x02, 0x03, 0x04,
        ],
    )
}

#[test]
fn multi_field_crypto_input_wire_contract_is_stable() -> Result<(), buffa::DecodeError> {
    let request = CryptoAeadSealRequest {
        algorithm: algorithm_identifier(Algorithm::Aead(EnumValue::from(
            AeadAlgorithm::AEAD_ALGORITHM_AES_256_GCM,
        )))
        .into(),
        key: vec![0x01].into(),
        nonce: vec![0x02].into(),
        aad: vec![0x03].into(),
        plaintext: vec![0x04].into(),
    };

    assert_golden_wire(
        &request,
        &[
            0x0a, 0x02, 0x28, 0x78, 0x12, 0x01, 0x01, 0x1a, 0x01, 0x02, 0x22, 0x01, 0x03, 0x2a,
            0x01, 0x04,
        ],
    )
}

#[test]
fn generated_hash_request_supports_strict_proto_json_transport(
) -> Result<(), GeneratedJsonTestError> {
    let request = CryptoHashRequest {
        algorithm: algorithm_identifier(Algorithm::Hash(EnumValue::from(
            HashAlgorithm::HASH_ALGORITHM_SHA2_256,
        )))
        .into(),
        input: b"abc".to_vec().into(),
    };

    let encoded_json =
        serde_json::to_vec(&request).map_err(|_| GeneratedJsonTestError::Serialize)?;
    let json_value: serde_json::Value =
        serde_json::from_slice(&encoded_json).map_err(|_| GeneratedJsonTestError::Parse)?;
    assert_eq!(
        json_value,
        json!({
            "algorithm": {
                "hash": "HASH_ALGORITHM_SHA2_256"
            },
            "input": "YWJj"
        })
    );

    let decoded: CryptoHashRequest =
        serde_json::from_slice(&encoded_json).map_err(|_| GeneratedJsonTestError::Parse)?;
    assert_eq!(decoded, request);
    Ok(())
}

#[test]
fn private_keypair_json_import_does_not_grant_export() -> Result<(), GeneratedJsonTestError> {
    let imported =
        serde_json::from_str::<CryptoKeyPair>(r#"{"publicKey":"AQI=","secretKey":"AwQ="}"#)
            .map_err(|_| GeneratedJsonTestError::Parse)?;
    assert_eq!(imported.public_key.as_slice(), &[1, 2]);
    assert_eq!(imported.secret_key.as_slice(), &[3, 4]);
    assert!(serde_json::to_string(&imported).is_err());

    let public = serde_json::from_str::<CryptoKeyPair>(r#"{"publicKey":"AQI=","secretKey":""}"#)
        .map_err(|_| GeneratedJsonTestError::Parse)?;
    let exported = serde_json::to_value(&public).map_err(|_| GeneratedJsonTestError::Serialize)?;
    assert_eq!(exported, json!({ "publicKey": "AQI=" }));
    Ok(())
}

#[test]
fn concrete_enum_json_rejection_uses_a_fixed_reason() {
    for (invalid, reason) in [
        (r#""untrusted-enum-selector""#, "unknown enum name"),
        ("4294967295", "enum number out of i32 range"),
        ("-2147483649", "enum number out of i32 range"),
        ("-123", "unknown enum number"),
    ] {
        let result = serde_json::from_str::<HashAlgorithm>(invalid);
        assert!(matches!(result, Err(error) if {
            let message = error.to_string();
            message.contains(reason) && !message.contains(invalid.trim_matches('"'))
        }));
    }
    assert!(matches!(
        serde_json::from_str::<HashAlgorithm>(r#""HASH_ALGORITHM_SHA2_256""#),
        Ok(HashAlgorithm::HASH_ALGORITHM_SHA2_256)
    ));
    assert_eq!(
        serde_json::from_str::<HashAlgorithm>("null").ok(),
        Some(HashAlgorithm::HASH_ALGORITHM_UNSPECIFIED)
    );
}

#[test]
fn guarded_enum_fields_keep_numeric_wire_values_and_fixed_json_diagnostics() {
    for (invalid, reason) in [
        (
            r#""untrusted-enum-selector""#,
            "unknown protobuf enum value",
        ),
        ("4294967295", "protobuf enum number is outside i32 range"),
        ("-2147483649", "protobuf enum number is outside i32 range"),
    ] {
        let json = format!(r#"{{"hash":{invalid}}}"#);
        let result = serde_json::from_str::<CryptoAlgorithmIdentifier>(&json);
        assert!(matches!(result, Err(error) if {
            let message = error.to_string();
            message.contains(reason) && !message.contains(invalid.trim_matches('"'))
        }));
    }
    assert!(matches!(
        serde_json::from_str::<CryptoAlgorithmIdentifier>(r#"{"hash":-123}"#),
        Ok(value) if matches!(value.algorithm.as_ref(), Some(Algorithm::Hash(EnumValue::Unknown(-123))))
    ));
    assert!(matches!(
        serde_json::from_str::<CryptoAlgorithmIdentifier>(r#"{"hash":null}"#),
        Ok(value) if value.algorithm.is_none()
    ));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn lenient_enum_json_still_filters_only_unknown_names() {
    use buffa::json::{with_json_parse_options, JsonParseOptions};

    let lenient = JsonParseOptions::new().ignore_unknown_enum_values(true);
    with_json_parse_options(&lenient, || {
        let unknown = r#""untrusted-enum-selector""#;
        assert!(serde_json::from_str::<HashAlgorithm>(unknown).is_err());
        assert!(matches!(
            serde_json::from_str::<CryptoAlgorithmIdentifier>(r#"{"hash":"untrusted-enum-selector"}"#),
            Ok(value) if value.algorithm.is_none()
        ));
        assert!(matches!(
            serde_json::from_str::<CryptoAlgorithmIdentifier>(r#"{"hash":12345}"#),
            Ok(value) if matches!(value.algorithm.as_ref(), Some(Algorithm::Hash(EnumValue::Unknown(12345))))
        ));
        assert!(
            serde_json::from_str::<CryptoAlgorithmIdentifier>(r#"{"hash":-2147483649}"#).is_err()
        );
    });
}

#[test]
fn generated_secret_bearing_request_json_shape_remains_schema_stable(
) -> Result<(), GeneratedJsonTestError> {
    let request = CryptoAeadSealRequest {
        algorithm: algorithm_identifier(Algorithm::Aead(EnumValue::from(
            AeadAlgorithm::AEAD_ALGORITHM_AES_256_GCM,
        )))
        .into(),
        key: vec![0x11; 32].into(),
        nonce: vec![0x22; 12].into(),
        aad: b"boundary aad".to_vec().into(),
        plaintext: b"transport plaintext".to_vec().into(),
    };

    let encoded_json =
        serde_json::to_vec(&request).map_err(|_| GeneratedJsonTestError::Serialize)?;
    let json_value: serde_json::Value =
        serde_json::from_slice(&encoded_json).map_err(|_| GeneratedJsonTestError::Parse)?;
    assert_eq!(
        json_value,
        json!({
            "algorithm": {
                "aead": "AEAD_ALGORITHM_AES_256_GCM"
            },
            "key": "ERERERERERERERERERERERERERERERERERERERERERE=",
            "nonce": "IiIiIiIiIiIiIiIi",
            "aad": "Ym91bmRhcnkgYWFk",
            "plaintext": "dHJhbnNwb3J0IHBsYWludGV4dA=="
        })
    );

    Ok(())
}
