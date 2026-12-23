// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bidirectional conversion between JWK and Multikey public-key envelopes.
#![cfg(feature = "jwk-multikey")]

//! Bidirectional conversion between JWK and Multikey public-key envelopes.

#[cfg(feature = "operation-response")]
pub use envelopes_jwk_multikey::proto_transforms;
pub use envelopes_jwk_multikey::{jwk_to_multikey, multikey_to_jwk, CryptoError};
