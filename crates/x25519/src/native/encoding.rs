// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;

/// Byte length of an encoded X25519 public key.
pub use crypto_core::contract_constants::x25519::X25519_PUBLIC_KEY_LEN;

// RFC 7748 accepts noncanonical u-coordinates for agreement. An encoded key
// used as an identifier needs one byte representation for each field element.
const FIELD_PRIME_LE: [u8; X25519_PUBLIC_KEY_LEN] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

fn validate_encoding(pubkey: &[u8]) -> Result<(), CryptoError> {
    let encoded: &[u8; X25519_PUBLIC_KEY_LEN] = pubkey
        .try_into()
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
    for index in (0..X25519_PUBLIC_KEY_LEN).rev() {
        match encoded[index].cmp(&FIELD_PRIME_LE[index]) {
            core::cmp::Ordering::Less => return Ok(()),
            core::cmp::Ordering::Greater => return Err(CryptoError::PRIMITIVE_INVALID_KEY),
            core::cmp::Ordering::Equal => {}
        }
    }
    Err(CryptoError::PRIMITIVE_INVALID_KEY)
}

include!("../gen/encoding.rs");
