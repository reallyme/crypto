// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Conversion between ReallyMe JWK public keys and multikey strings.

/// Protected standalone adapters for existing JWK and multikey transforms.
#[cfg(feature = "proto")]
pub mod proto_transforms;

mod to_jwk;
mod to_multikey;

pub use crypto_core::CryptoError;

pub use to_jwk::multikey_to_jwk;
pub use to_multikey::jwk_to_multikey;
