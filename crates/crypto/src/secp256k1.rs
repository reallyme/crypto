// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! secp256k1 ECDSA signs SHA-256(message) once, returns compact low-S `r || s`,
//! and uses compressed SEC1 public keys as the canonical API representation.
#![cfg(feature = "secp256k1")]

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
    decode_bip340_schnorr_public_key, decode_secp256k1_public_key, decompress_secp256k1_public_key,
    encode_bip340_schnorr_public_key, encode_secp256k1_public_key,
};

include!("gen/secp256k1_facade.rs");
