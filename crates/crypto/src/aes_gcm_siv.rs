// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AES-256-GCM-SIV nonce-misuse-resistant authenticated encryption primitive and
//! its typed key/nonce wrappers and length constants.
#![cfg(feature = "aes-gcm-siv")]

//! AES-256-GCM-SIV facade routes backed by the semantic AEAD operation owner.

use crypto_core::{AeadAlgorithm, CryptoError};

pub use crypto_aes256_gcm_siv::{
    Aes256GcmSivKey, Aes256GcmSivNonce, CiphertextWithTag, CiphertextWithTagRef, DecryptRequest,
    EncryptRequest, AES_256_GCM_SIV_KEY_LENGTH, AES_256_GCM_SIV_NONCE_LENGTH,
    AES_256_GCM_SIV_TAG_LENGTH,
};

include!("gen/aes256_gcm_siv_facade.rs");
