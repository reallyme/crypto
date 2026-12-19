// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Length in bytes of a ChaCha20-Poly1305 key (32 bytes / 256 bits).
pub use crypto_core::contract_constants::chacha20_poly1305::CHACHA20_POLY1305_KEY_LENGTH;
/// Length in bytes of an RFC 8439 ChaCha20-Poly1305 nonce (96 bits).
pub use crypto_core::contract_constants::chacha20_poly1305::CHACHA20_POLY1305_NONCE_LENGTH;
/// Length in bytes of a Poly1305 authentication tag (128 bits).
pub use crypto_core::contract_constants::chacha20_poly1305::CHACHA20_POLY1305_TAG_LENGTH;
/// Length in bytes of an XChaCha20-Poly1305 nonce (192 bits).
pub use crypto_core::contract_constants::chacha20_poly1305::XCHACHA20_POLY1305_NONCE_LENGTH;

include!("gen/owners.rs");
include!("gen/types_requests.rs");
