// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! JSON Web Key encoders for ReallyMe public key material.

//! The crate intentionally treats JWK as serialization over validated public
//! bytes. Classical curves follow JOSE conventions. Post-quantum public keys
//! use ReallyMe's draft-aligned `AKP` wire-format choice pinned by conformance
//! vectors so they do not overload RFC 8037 `OKP` curves.

mod canonicalize_jwk;
/// Protected standalone adapters for the existing public-key format encoders.
#[cfg(feature = "proto")]
pub mod proto_transforms;

/// Protected protobuf options and typed public-key adapters.
#[cfg(feature = "proto")]
pub mod proto_options;

/// JWK data structures and serialization options.
pub mod jwk;

pub mod ed25519;
pub mod mldsa87;
pub mod mlkem1024;
pub mod p256;
pub mod pq;
pub mod secp256k1;
pub mod x25519;

pub use jwk::{AkpJwk, EcJwk, Jwk, JwkOptions, Jwks, OkpJwk};

include!("gen/exports.rs");

mod error;
pub use crypto_core::CryptoError;
