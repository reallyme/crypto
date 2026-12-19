// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Length in bytes of an AES-128-GCM key (16 bytes / 128 bits).
pub use crypto_core::contract_constants::aes256_gcm::AES_128_GCM_KEY_LENGTH;
/// Length in bytes of an AES-192-GCM key (24 bytes / 192 bits).
pub use crypto_core::contract_constants::aes256_gcm::AES_192_GCM_KEY_LENGTH;
/// Length in bytes of an AES-256-GCM key (32 bytes / 256 bits).
pub use crypto_core::contract_constants::aes256_gcm::AES_256_GCM_KEY_LENGTH;
/// Length in bytes of an AES-256-GCM nonce (12 bytes / 96 bits).
pub use crypto_core::contract_constants::aes256_gcm::AES_256_GCM_NONCE_LENGTH;
/// Length in bytes of an AES-256-GCM authentication tag (16 bytes / 128 bits).
pub use crypto_core::contract_constants::aes256_gcm::AES_256_GCM_TAG_LENGTH;

include!("gen/owners.rs");
include!("gen/types_requests.rs");
