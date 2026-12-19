// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs)]

use reallyme_crypto::core::RngOutputKind;
use reallyme_crypto::secret_material::{
    operation_secret_material_policy, random_fill_secret_material_policy, BufferOwner,
    DestructionPolicy, ExportPolicy, OutputMaterial, SecretMaterialOperation, SecretSensitivity,
    ZeroizationPolicy,
};

#[test]
fn secret_material_operation_discriminants_remain_stable() {
    // Published identifiers leave gaps for additions within an operation family.
    let established_discriminants = [
        (SecretMaterialOperation::AeadSeal, 100),
        (SecretMaterialOperation::AeadOpen, 110),
        (SecretMaterialOperation::ConstantTimeCompare, 200),
        (SecretMaterialOperation::Hash, 300),
        (SecretMaterialOperation::ShakeExpand, 310),
        (SecretMaterialOperation::MacAuthenticate, 400),
        (SecretMaterialOperation::MacVerify, 410),
        (SecretMaterialOperation::KeyDerivation, 500),
        (SecretMaterialOperation::KeyWrap, 600),
        (SecretMaterialOperation::KeyUnwrap, 610),
        (SecretMaterialOperation::SignatureKeyGeneration, 700),
        (SecretMaterialOperation::SignatureKeyDerivation, 710),
        (SecretMaterialOperation::SignatureSign, 720),
        (SecretMaterialOperation::SignatureVerify, 730),
        (SecretMaterialOperation::SignatureEncoding, 740),
        (SecretMaterialOperation::KeyAgreementKeyGeneration, 800),
        (SecretMaterialOperation::KeyAgreementKeyDerivation, 810),
        (SecretMaterialOperation::KeyAgreementSharedSecret, 820),
        (SecretMaterialOperation::KemKeyGeneration, 900),
        (SecretMaterialOperation::KemKeyDerivation, 910),
        (SecretMaterialOperation::KemEncapsulate, 920),
        (SecretMaterialOperation::KemDecapsulate, 930),
        (SecretMaterialOperation::HpkeKeyGeneration, 1000),
        (SecretMaterialOperation::HpkeKeyDerivation, 1010),
        (SecretMaterialOperation::HpkeSenderSetup, 1020),
        (SecretMaterialOperation::HpkeReceiverSetup, 1030),
        (SecretMaterialOperation::HpkeSeal, 1040),
        (SecretMaterialOperation::HpkeOpen, 1050),
        (SecretMaterialOperation::HpkeExport, 1060),
        (SecretMaterialOperation::RandomFill, 1100),
        (SecretMaterialOperation::RandomNonce, 1110),
        (SecretMaterialOperation::RandomSalt, 1120),
        (SecretMaterialOperation::PublicKeyEncoding, 1200),
    ];
    for (operation, expected) in established_discriminants {
        assert_eq!(operation as i32, expected);
    }
}

#[test]
fn secret_results_require_zeroizing_owners() {
    let secret_operations = [
        SecretMaterialOperation::AeadOpen,
        SecretMaterialOperation::KeyUnwrap,
        SecretMaterialOperation::KeyDerivation,
        SecretMaterialOperation::KeyAgreementSharedSecret,
        SecretMaterialOperation::KemDecapsulate,
        SecretMaterialOperation::HpkeOpen,
        SecretMaterialOperation::HpkeExport,
    ];

    for operation in secret_operations {
        let policy = operation_secret_material_policy(operation);
        assert_eq!(policy.output_material, OutputMaterial::Secret);
        assert_eq!(policy.output.owner, BufferOwner::OperationLayer);
        assert_eq!(policy.output.sensitivity, SecretSensitivity::Secret);
        assert_eq!(
            policy.output.zeroization,
            ZeroizationPolicy::OwnerZeroizesOnDrop
        );
        assert_eq!(policy.output.export, ExportPolicy::SecretOwnerRequired);
        assert_eq!(policy.output.destruction, DestructionPolicy::ZeroizeOnDrop);
    }
}

#[test]
fn caller_owned_random_output_keeps_cleanup_with_the_caller() {
    let policy = random_fill_secret_material_policy(RngOutputKind::Aes256GcmKey);

    assert_eq!(policy.output.owner, BufferOwner::Caller);
    assert_eq!(
        policy.output.zeroization,
        ZeroizationPolicy::CallerRetainsResponsibility
    );
    assert_eq!(
        policy.output.destruction,
        DestructionPolicy::CallerControlled
    );
}

#[test]
fn hpke_live_contexts_are_non_exportable_and_zeroized_on_drop() {
    for operation in [
        SecretMaterialOperation::HpkeSenderSetup,
        SecretMaterialOperation::HpkeReceiverSetup,
    ] {
        let policy = operation_secret_material_policy(operation);

        assert_eq!(policy.output_material, OutputMaterial::Mixed);
        assert_eq!(policy.output.owner, BufferOwner::OperationLayer);
        assert_eq!(policy.output.sensitivity, SecretSensitivity::Secret);
        assert_eq!(
            policy.output.zeroization,
            ZeroizationPolicy::OwnerZeroizesOnDrop
        );
        assert_eq!(policy.output.export, ExportPolicy::NonExportable);
        assert_eq!(policy.output.destruction, DestructionPolicy::ZeroizeOnDrop);
        assert_eq!(policy.response_wire.sensitivity, SecretSensitivity::Public);
    }
}

#[test]
fn random_fill_policy_distinguishes_public_nonce_and_secret_key_output() {
    let nonce = random_fill_secret_material_policy(RngOutputKind::AeadNonce12);
    let key = random_fill_secret_material_policy(RngOutputKind::Aes256GcmKey);

    assert_eq!(nonce.output.sensitivity, SecretSensitivity::Public);
    assert_eq!(nonce.output.zeroization, ZeroizationPolicy::NotRequired);
    assert_eq!(key.output.sensitivity, SecretSensitivity::Secret);
    assert_eq!(
        key.output.zeroization,
        ZeroizationPolicy::CallerRetainsResponsibility
    );
}

#[test]
fn random_fill_policy_requires_argon2_salt_owners_to_clear_on_drop() {
    for kind in [RngOutputKind::Argon2Salt16, RngOutputKind::Argon2Salt32] {
        let policy = random_fill_secret_material_policy(kind);

        assert_eq!(policy.output.sensitivity, SecretSensitivity::Sensitive);
        assert_eq!(
            policy.output.zeroization,
            ZeroizationPolicy::OwnerZeroizesOnDrop
        );
        assert_eq!(policy.output.destruction, DestructionPolicy::ZeroizeOnDrop);
    }
}

#[test]
fn public_results_do_not_downgrade_secret_input_ownership() {
    let policy = operation_secret_material_policy(SecretMaterialOperation::SignatureSign);

    assert_eq!(policy.output_material, OutputMaterial::Public);
    assert_eq!(policy.input.owner, BufferOwner::Caller);
    assert_eq!(policy.input.sensitivity, SecretSensitivity::Secret);
    assert_eq!(
        policy.input.zeroization,
        ZeroizationPolicy::CallerRetainsResponsibility
    );
    assert_eq!(policy.request_wire.sensitivity, SecretSensitivity::Secret);
    assert_eq!(
        policy.request_wire.zeroization,
        ZeroizationPolicy::OwnerZeroizesOnDrop
    );
}

#[test]
fn signature_verification_does_not_invent_secret_material() {
    let policy = operation_secret_material_policy(SecretMaterialOperation::SignatureVerify);

    assert_eq!(policy.input.sensitivity, SecretSensitivity::Public);
    assert_eq!(policy.output.sensitivity, SecretSensitivity::Public);
    assert_eq!(policy.output_material, OutputMaterial::Public);
}

#[test]
fn signature_encoding_does_not_invent_secret_material() {
    let policy = operation_secret_material_policy(SecretMaterialOperation::SignatureEncoding);

    assert_eq!(policy.input.sensitivity, SecretSensitivity::Public);
    assert_eq!(policy.output.sensitivity, SecretSensitivity::Public);
    assert_eq!(policy.output_material, OutputMaterial::Public);
}

#[test]
fn key_generation_does_not_invent_a_secret_input_owner() {
    let policy = operation_secret_material_policy(SecretMaterialOperation::SignatureKeyGeneration);

    assert_eq!(policy.input.sensitivity, SecretSensitivity::Public);
    assert_eq!(policy.output_material, OutputMaterial::Mixed);
    assert_eq!(policy.output.sensitivity, SecretSensitivity::Secret);
    assert_eq!(
        policy.output.zeroization,
        ZeroizationPolicy::OwnerZeroizesOnDrop
    );
}

#[test]
fn platform_lifecycle_failures_are_fixed_provider_reasons() {
    let reasons = [
        (
            crypto_core::CryptoError::PROVIDER_KEY_EXISTS,
            "CRYPTO_ERROR_REASON_PROVIDER_KEY_EXISTS",
        ),
        (
            crypto_core::CryptoError::PROVIDER_KEY_NOT_FOUND,
            "CRYPTO_ERROR_REASON_PROVIDER_KEY_NOT_FOUND",
        ),
        (
            crypto_core::CryptoError::PROVIDER_ACCESS_DENIED,
            "CRYPTO_ERROR_REASON_PROVIDER_ACCESS_DENIED",
        ),
        (
            crypto_core::CryptoError::PROVIDER_USER_AUTHENTICATION_REQUIRED,
            "CRYPTO_ERROR_REASON_PROVIDER_USER_AUTHENTICATION_REQUIRED",
        ),
        (
            crypto_core::CryptoError::PROVIDER_USER_CANCELED,
            "CRYPTO_ERROR_REASON_PROVIDER_USER_CANCELED",
        ),
        (
            crypto_core::CryptoError::PROVIDER_HARDWARE_UNAVAILABLE,
            "CRYPTO_ERROR_REASON_PROVIDER_HARDWARE_UNAVAILABLE",
        ),
        (
            crypto_core::CryptoError::PROVIDER_HARDWARE_REJECTED_KEY,
            "CRYPTO_ERROR_REASON_PROVIDER_HARDWARE_REJECTED_KEY",
        ),
    ];

    for (reason, expected) in reasons {
        let error = reason;
        assert_eq!(error.to_string(), expected);
    }
}
