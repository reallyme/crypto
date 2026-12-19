// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use ed25519_dalek::{Signature, Signer, SigningKey};

include!("../gen/sign.rs");

fn sign_message(
    seed: &[u8; ED25519_SECRET_KEY_LEN],
    message: &[u8],
) -> [u8; ED25519_SIGNATURE_LENGTH] {
    let signing_key = SigningKey::from(seed);
    let sig: Signature = signing_key.sign(message);
    sig.to_bytes()
}
