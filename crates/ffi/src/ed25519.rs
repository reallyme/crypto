// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Length in bytes of an Ed25519 secret-key seed (32).
pub use crypto_core::contract_constants::ed25519::ED25519_SECRET_KEY_LEN;
/// Length in bytes of an Ed25519 signature (64).
pub use crypto_core::contract_constants::ed25519::ED25519_SIGNATURE_LENGTH as ED25519_SIGNATURE_LEN;
/// Length in bytes of an Ed25519 public key (32).
pub use crypto_core::contract_constants::ed25519::PUBLIC_KEY_LENGTH as ED25519_PUBLIC_KEY_LEN;

include!("gen/ed25519.rs");
