// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! NIST P-521 (secp521r1) ECDSA and ECDH, with public-key
//! compression/decompression helpers.
#![cfg(feature = "p521")]

//! P-521 root facade with signature and key agreement routed through operations.

use crypto_core::{Algorithm, CryptoError};
use zeroize::Zeroizing;

pub use crypto_p521::{
    P521_PUBLIC_KEY_COMPRESSED_LEN, P521_PUBLIC_KEY_RAW_LEN, P521_PUBLIC_KEY_UNCOMPRESSED_LEN,
    P521_SECRET_KEY_LEN, P521_SHARED_SECRET_LEN, P521_SIGNATURE_DER_MAX_LEN,
};

#[cfg(any(feature = "native", feature = "wasm"))]
pub use crypto_p521::{compress_public_key, decompress_public_key};

include!("gen/p521_facade.rs");
