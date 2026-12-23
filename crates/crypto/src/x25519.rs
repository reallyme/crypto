// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! X25519 Diffie–Hellman key agreement and public-key encoding.
#![cfg(feature = "x25519")]

//! X25519 root facade with key agreement routed through the operation layer.

use crypto_core::{Algorithm, CryptoError};
use zeroize::Zeroizing;

#[cfg(any(feature = "native", feature = "wasm"))]
pub use crypto_x25519::{decode_public_key, encode_public_key};

include!("gen/x25519_facade.rs");
