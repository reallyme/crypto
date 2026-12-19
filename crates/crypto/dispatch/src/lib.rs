// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Algorithm dispatch and structural validation.
//!
//! This crate is the runtime seam between an [`Algorithm`](crypto_core::Algorithm)
//! selector and the concrete primitive that implements it. Given an
//! algorithm value it routes keygen, sign/verify, key agreement, and KEM
//! encapsulate/decapsulate to the matching primitive adapter, and it binds public keys to their multicodec/multikey
//! encodings.
//!
//! Two safety properties are enforced here rather than left to callers:
//! [`verify`] fails closed — an invalid signature is an
//! [`AlgorithmError::PRIMITIVE_INVALID_SIGNATURE`], never `Ok(false)` — and every
//! secret returned (generated private keys, shared secrets, decapsulated
//! secrets) is carried in a zeroizing wrapper. Length and key-shape checks are
//! performed by the selected primitive's typed constructors and are exercised
//! by dispatch-level negative tests so algorithm routing cannot silently
//! truncate, pad, or reinterpret caller bytes.
//!
//! Constant-time behavior for authentication comparisons is inherited from the
//! wrapped primitive crates. Dispatch does not reimplement tag, MAC, or
//! signature comparison logic; it routes to the primitive verifier and maps
//! the verifier's typed failure into this crate's fail-closed result.

#![doc = include_str!("../README.md")]

#[cfg(feature = "proto")]
mod convert_proto_policy;

/// Protected standalone adapters for multikey generation, encoding and binding.
#[cfg(feature = "proto")]
pub mod proto_multikey;

// Core modules
/// Error type returned by dispatch operations.
pub mod error;
// Only the registry can select an adapter. Direct calls would skip the
// provider decision for the requested algorithm and operation.
mod algorithms;
#[cfg(any(
    feature = "ed25519",
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "secp256k1",
    feature = "ml-dsa-44",
    feature = "ml-dsa-65",
    feature = "ml-dsa-87"
))]
mod traits;

// Dispatch entry points
/// Keypair generation with multikey-encoded public keys.
pub mod keypair;
/// Multicodec/multikey encoding of public keys.
pub mod multikey;
/// Explicit provider selection, custody, lane, and fallback decisions.
pub mod provider;
/// Runtime dispatch entry points for sign/verify, key agreement, and KEM.
pub mod registry;
mod sec1_identity;
/// Structural validation of verification-method multikeys.
pub mod validation;
#[cfg(feature = "x25519")]
mod x25519_identity;

// Re-export error type
pub use error::AlgorithmError;
// Re-export public dispatch API

pub use registry::{
    derive_keypair, derive_shared_secret, generate_keypair, kem_decapsulate, kem_encapsulate, sign,
    verify,
};

pub use keypair::{generate_multikey_keypair, GeneratedKeypair};

pub use multikey::public_key_to_multikey;

pub use provider::{
    provider_decision, FallbackPolicy, KeyCopyBoundary, KeyResidency, ProviderDecision,
    ProviderDisposition, ProviderKind, ProviderLane, ProviderOperation, ProviderOutputPolicy,
    ProviderPolicyReason,
};

pub use validation::validate_verification_method_multikey;
