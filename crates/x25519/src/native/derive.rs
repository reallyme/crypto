// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::contract_constants::x25519::{
    X25519_PRIVATE_KEY_LEN, X25519_PUBLIC_KEY_LEN, X25519_SHARED_SECRET_LEN,
};
use crypto_core::CryptoError;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

include!("../gen/derive.rs");

fn agree_shared_secret(
    sk_bytes: &mut [u8; X25519_PRIVATE_KEY_LEN],
    pk_bytes: &[u8; X25519_PUBLIC_KEY_LEN],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let sk = StaticSecret::from(*sk_bytes);
    // Wipe the stack copy of the secret scalar; `StaticSecret` owns its own
    // zeroize-on-drop copy from here on.
    sk_bytes.zeroize();
    let pk = PublicKey::from(*pk_bytes);

    let shared = sk.diffie_hellman(&pk);
    release_shared_secret(shared.as_bytes(), shared.was_contributory())
}

fn release_shared_secret(
    bytes: &[u8; X25519_SHARED_SECRET_LEN],
    contributory: bool,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if !contributory {
        return Err(CryptoError::PRIMITIVE_INVALID_SHARED_SECRET);
    }
    let mut secret = Zeroizing::new(Vec::new());
    secret
        .try_reserve_exact(X25519_SHARED_SECRET_LEN)
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    secret.extend_from_slice(bytes);
    Ok(secret)
}

#[cfg(kani)]
#[path = "derive/proof_tests.rs"]
mod proof_tests;
