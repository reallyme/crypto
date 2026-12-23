// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ChaCha20-Poly1305 and XChaCha20-Poly1305 authenticated encryption
//! primitives with typed key and nonce wrappers.
#![cfg(feature = "chacha20-poly1305")]

//! ChaCha20-Poly1305 facade routes backed by the semantic AEAD operation owner.

use crypto_core::{AeadAlgorithm, CryptoError};

pub use crypto_chacha20_poly1305::{
    ChaCha20Poly1305Key, ChaCha20Poly1305Nonce, CiphertextWithTag, CiphertextWithTagRef,
    DecryptRequest, EncryptRequest, XChaCha20Poly1305DecryptRequest,
    XChaCha20Poly1305EncryptRequest, XChaCha20Poly1305Nonce, CHACHA20_POLY1305_KEY_LENGTH,
    CHACHA20_POLY1305_NONCE_LENGTH, CHACHA20_POLY1305_TAG_LENGTH, XCHACHA20_POLY1305_NONCE_LENGTH,
};

include!("gen/chacha20_poly1305_facade.rs");
