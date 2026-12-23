// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AES-GCM authenticated encryption primitives and their typed key/nonce
//! wrappers and length constants.
#![cfg(feature = "aes")]

//! AES-GCM facade routes backed by the semantic AEAD operation owner.
//!
//! Callers supply the nonce. Never reuse a key and nonce pair for encryption.
//! MLS and HPKE derive nonces from their protocol key schedules.

use crypto_core::{AeadAlgorithm, CryptoError};

pub use crypto_aes256_gcm::{
    Aes128GcmDecryptRequest, Aes128GcmEncryptRequest, Aes128GcmKey, Aes128GcmNonce,
    Aes192GcmDecryptRequest, Aes192GcmEncryptRequest, Aes192GcmKey, Aes192GcmNonce, Aes256GcmKey,
    Aes256GcmNonce, CiphertextWithTag, CiphertextWithTagRef, DecryptRequest, EncryptRequest,
    AES_128_GCM_KEY_LENGTH, AES_128_GCM_NONCE_LENGTH, AES_128_GCM_TAG_LENGTH,
    AES_192_GCM_KEY_LENGTH, AES_192_GCM_NONCE_LENGTH, AES_192_GCM_TAG_LENGTH,
    AES_256_GCM_KEY_LENGTH, AES_256_GCM_NONCE_LENGTH, AES_256_GCM_TAG_LENGTH,
};

include!("gen/aes256_gcm_facade.rs");
