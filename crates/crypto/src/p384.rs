// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! NIST P-384 (secp384r1) ECDSA and ECDH, with public-key
//! compression/decompression helpers.
#![cfg(feature = "p384")]

//! P-384 root facade with signature and key agreement routed through operations.

use crypto_core::{Algorithm, CryptoError};
use zeroize::Zeroizing;

pub use crypto_p384::{
    P384_PUBLIC_KEY_COMPRESSED_LEN, P384_PUBLIC_KEY_RAW_LEN, P384_PUBLIC_KEY_UNCOMPRESSED_LEN,
    P384_SECRET_KEY_LEN, P384_SHARED_SECRET_LEN, P384_SIGNATURE_DER_MAX_LEN,
};

#[cfg(any(feature = "native", feature = "wasm"))]
pub use crypto_p384::{compress_public_key, decompress_public_key};

include!("gen/p384_facade.rs");
