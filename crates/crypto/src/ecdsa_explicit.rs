// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "ecdsa-explicit")]

//! ECDSA with explicit hash, input semantics and encoding.
//!
//! Certificate callers supply exact validated TBS bytes and select the hash
//! from the signature OID. Curve selection never implies a hash. Protocol
//! restrictions on curve/hash combinations belong to the calling protocol.
//! Verification accepts mathematically valid high-S signatures; low-S
//! canonicalization remains an explicit policy in the existing P-256 APIs.

#[cfg(all(feature = "brainpool-openssl", not(target_arch = "wasm32")))]
mod brainpool;
mod digest;
mod encode;
#[cfg(feature = "operation-response")]
pub mod format_contract;
#[cfg(feature = "operation-response")]
mod identity;
mod key;
#[cfg(all(
    feature = "brainpool",
    not(all(feature = "brainpool-openssl", not(target_arch = "wasm32")))
))]
mod portable_brainpool;
mod sign;
mod verify;

#[cfg(feature = "operation-response")]
pub mod contract;

use crypto_core::CryptoError;

pub use key::EcdsaKey;
pub use sign::{sign_with_provider, OpaqueEcdsaSigner};
pub use verify::{validate_public_key, verify};

include!("gen/operations/ecdsa_curve.rs");

include!("gen/operations/ecdsa_hash.rs");

include!("gen/ecdsa_inputs.rs");

include!("gen/operations/ecdsa_encoding.rs");
