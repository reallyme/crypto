// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ed25519 signatures: keypair generation, sign/verify, and public-key encoding.
#![cfg(feature = "ed25519")]

//! Ed25519 root facade routed through the signature operation layer.

use crypto_core::{Algorithm, CryptoError};
use zeroize::Zeroizing;

// The primitive only defines these encoding helpers when a backend is present.
#[cfg(any(feature = "native", feature = "wasm"))]
pub use crypto_ed25519::{assert_public_key, decode_public_key, encode_public_key};

include!("gen/ed25519_facade.rs");
