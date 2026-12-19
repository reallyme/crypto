// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Platform-key semantic classification tests.

use reallyme_crypto::operations::platform_key::PlatformKeyOperation;
use reallyme_crypto::operations::OperationFamily;

#[test]
fn platform_key_operations_have_one_semantic_family() {
    let operations = [
        PlatformKeyOperation::Generate,
        PlatformKeyOperation::GetPublicKey,
        PlatformKeyOperation::Sign,
        PlatformKeyOperation::Verify,
        PlatformKeyOperation::DeriveSharedSecret,
        PlatformKeyOperation::Delete,
        PlatformKeyOperation::Attest,
    ];

    for operation in operations {
        assert_eq!(operation.family(), OperationFamily::PlatformKey);
    }
}

#[test]
fn platform_key_secret_and_handle_policy_is_explicit() {
    for (operation, existing, secret) in [
        (PlatformKeyOperation::Generate, false, false),
        (PlatformKeyOperation::GetPublicKey, true, false),
        (PlatformKeyOperation::Sign, true, false),
        (PlatformKeyOperation::Verify, true, false),
        (PlatformKeyOperation::DeriveSharedSecret, true, true),
        (PlatformKeyOperation::Delete, true, false),
        (PlatformKeyOperation::Attest, true, false),
    ] {
        assert_eq!(operation.requires_existing_key(), existing);
        assert_eq!(operation.produces_secret_material(), secret);
    }
}
