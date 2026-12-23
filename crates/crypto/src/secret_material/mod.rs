// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed ownership, retention, export, and destruction contracts for secrets.

//! Typed secret-material ownership and cleanup contracts.
//!
//! These records describe the security contract enforced by semantic
//! operation entry points. They never contain runtime key material.

/// Read-only schema-backed policy queries.
#[cfg(feature = "operation-response")]
pub mod contract;
#[cfg(feature = "operation-response")]
mod convert_proto_policy;
mod policy;

pub use self::policy::{
    operation_secret_material_policy, random_fill_secret_material_policy, BufferOwner,
    DestructionPolicy, ExportPolicy, MaterialPolicy, OperationSecretMaterialPolicy, OutputMaterial,
    RetentionPolicy, SecretMaterialOperation, SecretSensitivity, ZeroizationPolicy,
};

pub(crate) use self::policy::bind_operation_policy;
#[cfg(feature = "csprng")]
pub(crate) use self::policy::bind_random_fill_policy;
