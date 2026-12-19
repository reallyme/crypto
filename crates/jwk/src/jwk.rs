// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared JWK data structures.

use crate::CryptoError;

pub(crate) mod copy_text;
mod deserialize;
mod public_key;

#[cfg(feature = "proto")]
pub(crate) use public_key::decode_akp_public_key;

include!("gen/jwk.rs");
include!("gen/read_jwk.rs");

#[cfg(feature = "proto")]
impl Jwks {
    pub(crate) fn clear_keys(&mut self) {
        for key in &mut self.keys {
            zeroize::Zeroize::zeroize(key);
        }
    }
}
