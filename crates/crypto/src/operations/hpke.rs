// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Semantic owner for HPKE key management, encryption, and export operations.

use crypto_hpke::{
    HpkeExporterSecret, HpkeKeyPair, HpkeOpenOutput, HpkeOpenRequest, HpkePskOpenRequest,
    HpkePskSealRequest, HpkeReceiverExportRequest, HpkeSealOutput, HpkeSealRequest,
    HpkeSenderExportOutput, HpkeSenderExportRequest, HpkeSuite,
};
use zeroize::ZeroizeOnDrop;

use crate::operations::OperationError;
use crate::secret_material::{bind_operation_policy, SecretMaterialOperation};

/// Minimum IKM length accepted by raw and serialized HPKE boundaries.
///
/// Each boundary applies this 256-bit floor so trivially enumerable caller
/// input fails closed before invoking a KEM's derivation procedure.
pub use crypto_core::contract_constants::operation_hpke::HPKE_OPERATION_MIN_INPUT_KEY_MATERIAL_LEN;

include!("../gen/hpke_signatures.rs");

/// Generates a recipient keypair for the selected HPKE KEM.
pub fn keygen(suite: HpkeSuite) -> Result<HpkeKeyPair, OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::HpkeKeyGeneration);
    crypto_hpke::keygen(suite)
}

/// Deterministically derives a recipient keypair from suite-specific input keying material.
pub fn derive_keypair(
    suite: HpkeSuite,
    input_key_material: &[u8],
) -> Result<HpkeKeyPair, OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::HpkeKeyDerivation);
    crypto_hpke::derive_keypair(suite, input_key_material)
}

/// Deterministically derives a recipient keypair from at least 32 bytes of input keying material.
///
/// The selected KEM owns its registered HPKE `DeriveKeyPair` procedure, so MLS
/// adapters do not need to reproduce KEM-specific normalization themselves.
pub fn derive_keypair_from_ikm(
    suite: HpkeSuite,
    input_key_material: &[u8],
) -> Result<HpkeKeyPair, OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::HpkeKeyDerivation);
    if input_key_material.len() < HPKE_OPERATION_MIN_INPUT_KEY_MATERIAL_LEN {
        return Err(crypto_core::CryptoError::PRIMITIVE_INVALID_LENGTH);
    }
    crypto_hpke::derive_keypair_from_ikm(suite, input_key_material)
}

include!("../gen/operations/hpke_outputs.rs");

include!("../gen/hpke_contexts.rs");

/// Establishes a PSK-mode sender context before the caller constructs AAD.
pub fn setup_sender_psk(
    request: &crypto_hpke::HpkePskSenderSetupRequest<'_>,
) -> Result<HpkePskSenderSetupOutput, OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::HpkeSenderSetup);
    let output = crypto_hpke::setup_sender_psk(request)?;
    Ok(HpkePskSenderSetupOutput {
        encapsulated_key: output.encapsulated_key,
        context: HpkeSenderContext {
            inner: output.context,
        },
    })
}

/// Establishes a PSK-mode receiver context for an encapsulated key.
pub fn setup_receiver_psk(
    request: &crypto_hpke::HpkePskReceiverSetupRequest<'_>,
) -> Result<HpkeReceiverContext, OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::HpkeReceiverSetup);
    let inner = crypto_hpke::setup_receiver_psk(request)?;
    Ok(HpkeReceiverContext { inner })
}

/// Seals one HPKE Base-mode message.
///
/// The caller does not supply a nonce. HPKE derives the AEAD nonce from the
/// key schedule and fresh KEM encapsulation state inside the protocol owner.
pub fn seal_base(request: &HpkeSealRequest<'_>) -> Result<HpkeSealOutput, OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::HpkeSeal);
    crypto_hpke::seal_base(request)
}

/// Opens and authenticates one HPKE Base-mode message.
pub fn open_base(request: &HpkeOpenRequest<'_>) -> Result<HpkeOpenOutput, OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::HpkeOpen);
    crypto_hpke::open_base(request)
}

/// Establishes an HPKE sender context and exports secret keying material.
pub fn sender_export(
    request: &HpkeSenderExportRequest<'_>,
) -> Result<HpkeSenderExportOutput, OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::HpkeExport);
    crypto_hpke::sender_export(request)
}

/// Establishes the matching HPKE receiver context and exports secret keying material.
pub fn receiver_export(
    request: &HpkeReceiverExportRequest<'_>,
) -> Result<HpkeExporterSecret, OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::HpkeExport);
    crypto_hpke::receiver_export(request)
}

/// Seals one HPKE PSK-mode message with paired high-entropy PSK inputs.
pub fn seal_psk(request: &HpkePskSealRequest<'_>) -> Result<HpkeSealOutput, OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::HpkeSeal);
    crypto_hpke::seal_psk(request)
}

/// Opens and authenticates one HPKE PSK-mode message.
pub fn open_psk(request: &HpkePskOpenRequest<'_>) -> Result<HpkeOpenOutput, OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::HpkeOpen);
    crypto_hpke::open_psk(request)
}

/// Seals one Base-mode message with deterministic KEM randomness.
#[cfg(feature = "test-vectors")]
pub fn seal_base_derand(
    request: &crypto_hpke::HpkeDerandSealRequest<'_>,
) -> Result<HpkeSealOutput, OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::HpkeSeal);
    crypto_hpke::seal_base_derand(request)
}

/// Establishes a deterministic Base-mode sender context and exports secret material.
#[cfg(feature = "test-vectors")]
pub fn sender_export_derand(
    request: &crypto_hpke::HpkeDerandSenderExportRequest<'_>,
) -> Result<HpkeSenderExportOutput, OperationError> {
    let _policy = bind_operation_policy(SecretMaterialOperation::HpkeExport);
    crypto_hpke::sender_export_derand(request)
}
