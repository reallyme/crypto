// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Schema policy descriptors preserve native policy and never authorize execution.

use super::{
    BufferOwner, DestructionPolicy, ExportPolicy, MaterialPolicy, OperationSecretMaterialPolicy,
    OutputMaterial, RetentionPolicy, SecretMaterialOperation, SecretSensitivity, ZeroizationPolicy,
};
use buffa::EnumValue;
use buffa::MessageField;
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    BufferOwner as ProtoBufferOwner, DestructionPolicy as ProtoDestructionPolicy,
    ExportPolicy as ProtoExportPolicy, OutputMaterial as ProtoOutputMaterial,
    RetentionPolicy as ProtoRetentionPolicy,
    SecretMaterialOperation as ProtoSecretMaterialOperation,
    SecretSensitivity as ProtoSecretSensitivity, ZeroizationPolicy as ProtoZeroizationPolicy,
};
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    MaterialPolicy as ProtoMaterialPolicy,
    OperationSecretMaterialPolicy as ProtoOperationSecretMaterialPolicy,
};

include!("../gen/secret_material/convert_enums.rs");

// These conversions report native enforcement decisions. No reverse conversion
// accepts a caller record as ownership, retention or export authorization.
impl From<MaterialPolicy> for ProtoMaterialPolicy {
    fn from(value: MaterialPolicy) -> Self {
        // An added native field must acquire a schema mapping before this compiles.
        let MaterialPolicy {
            owner,
            sensitivity,
            retention,
            zeroization,
            export,
            destruction,
        } = value;
        Self {
            owner: ProtoBufferOwner::from(owner).into(),
            sensitivity: ProtoSecretSensitivity::from(sensitivity).into(),
            retention: ProtoRetentionPolicy::from(retention).into(),
            zeroization: ProtoZeroizationPolicy::from(zeroization).into(),
            export: ProtoExportPolicy::from(export).into(),
            destruction: ProtoDestructionPolicy::from(destruction).into(),
        }
    }
}

impl From<OperationSecretMaterialPolicy> for ProtoOperationSecretMaterialPolicy {
    fn from(value: OperationSecretMaterialPolicy) -> Self {
        // An added native field must acquire a schema mapping before this compiles.
        let OperationSecretMaterialPolicy {
            input,
            output,
            request_wire,
            response_wire,
            output_material,
        } = value;
        Self {
            input: MessageField::some(input.into()),
            output: MessageField::some(output.into()),
            request_wire: MessageField::some(request_wire.into()),
            response_wire: MessageField::some(response_wire.into()),
            output_material: ProtoOutputMaterial::from(output_material).into(),
        }
    }
}
