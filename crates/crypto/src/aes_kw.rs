// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AES-128, AES-192, and AES-256 Key Wrap (RFC 3394) for compact key material.
#![cfg(feature = "aes-kw")]

//! AES-KW facade routes backed by the semantic key-wrap operation owner.

use crypto_core::{CryptoError, KeyWrapAlgorithm};

pub use crypto_aes_kw::{
    Aes128KwKek, Aes192KwKek, Aes256KwKek, AesKwKeyData, AesKwWrappedKey, AES_128_KW_KEK_LENGTH,
    AES_192_KW_KEK_LENGTH, AES_256_KW_KEK_LENGTH, AES_KW_BLOCK_LENGTH,
    AES_KW_INTEGRITY_CHECK_LENGTH, AES_KW_MAX_KEY_DATA_LENGTH, AES_KW_MIN_KEY_DATA_LENGTH,
    AES_KW_MIN_WRAPPED_KEY_LENGTH,
};

include!("gen/key_wrap_facade.rs");
