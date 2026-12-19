// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

include!("../gen/keypair.rs");

fn public_from_seed(seed: &[u8; X25519_PRIVATE_KEY_LEN]) -> [u8; X25519_PUBLIC_KEY_LEN] {
    // Clamping belongs to scalar multiplication. Return the original seed
    // to the caller so importing it later reproduces the same keypair.
    PublicKey::from(&StaticSecret::from(*seed)).to_bytes()
}
