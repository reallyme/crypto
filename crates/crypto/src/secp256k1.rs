// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! secp256k1 root facade with ECDSA routed through the operation layer.

use crypto_core::{Algorithm, CryptoError};
use zeroize::Zeroizing;

pub use crypto_secp256k1::{
    secp256k1_ecdsa_der_to_jose_signature, secp256k1_ecdsa_jose_signature_to_der,
    BIP340_SCHNORR_AUX_RAND_LEN, BIP340_SCHNORR_MESSAGE_LEN, BIP340_SCHNORR_PUBLIC_KEY_LEN,
    BIP340_SCHNORR_SIGNATURE_LEN, SECP256K1_ECDSA_JOSE_SIGNATURE_LEN, SECP256K1_SECRET_KEY_LEN,
};

#[cfg(any(feature = "native", feature = "wasm"))]
pub use crypto_secp256k1::{
    decode_bip340_schnorr_public_key, decode_public_key, decompress_public_key,
    encode_bip340_schnorr_public_key, encode_public_key,
};

include!("gen/secp256k1_facade.rs");

pub use crate::operations::signature::derive_bip340_public_key as derive_bip340_schnorr_public_key;
pub use crate::operations::signature::sign_bip340 as sign_bip340_schnorr;
pub use crate::operations::signature::verify_bip340 as verify_bip340_schnorr;

/// Generate a BIP-340 keypair with a canonical x-only public key.
pub fn generate_bip340_schnorr_keypair() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    crate::operations::signature::generate_bip340_key_pair()
        .map(|key_pair| (key_pair.public_key, key_pair.secret_key))
}

/// Reconstruct a BIP-340 keypair from a validated secp256k1 secret scalar.
pub fn generate_bip340_schnorr_keypair_from_secret_key(
    secret_key: &[u8],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    crate::operations::signature::derive_bip340_key_pair(secret_key)
        .map(|key_pair| (key_pair.public_key, key_pair.secret_key))
}
