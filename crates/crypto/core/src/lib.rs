// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared algorithm identities and schema-defined failures.
//!
//! Algorithm selectors have total checked protobuf bridges. Native failures
//! use the canonical schema reason without per-area diagnostic vocabularies.
//! This package contains no cryptographic implementations.

/// Algorithm identifier enums shared across the workspace.
pub mod algorithm;
mod authenticate_record;
/// Canonical schema-defined error types.
pub mod error;
/// Fixed-width authentication handoffs for record-opening providers.
#[doc(hidden)]
#[path = "gen/open_record.rs"]
pub mod open_record;
mod sec1;
/// Curve-specific admission checks before backend point validation.
#[doc(hidden)]
#[path = "gen/sec1_encodings.rs"]
pub mod sec1_encodings;
#[path = "clear_retired_stack.rs"]
mod sensitive_stack;
mod slh_dsa;

/// Random output-purpose vocabulary shared with entropy providers.
pub mod random;

pub use algorithm::{AeadAlgorithm, Algorithm, HashAlgorithm, KeyWrapAlgorithm, MacAlgorithm};
/// Immutable primitive parameters and limits generated from the schema.
pub use crypto_proto::contract_constants;
pub use error::{CryptoError, CryptoErrorBranch, CryptoErrorReason};
pub use random::RngOutputKind;
#[doc(hidden)]
pub use sensitive_stack::{with_sensitive_large_stack, with_sensitive_stack};
pub use slh_dsa::SlhDsaSizes;

/// Owner-local conversions from schema-defined algorithm identities.
#[cfg(feature = "protobuf")]
pub mod convert;
