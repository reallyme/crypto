// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::error::JwkMultikeyError;
use codec_multikey::parse_multikey;
use envelopes_jwk::{Jwk, JwkOptions};

include!("gen/decode_key.rs");

/// Converts a multikey string into the corresponding public JWK.
pub fn multikey_to_jwk(multikey: &str, options: JwkOptions) -> MultikeyToJwkResult {
    let parsed =
        parse_multikey(multikey).map_err(|_| JwkMultikeyError::PRIMITIVE_INVALID_ENCODING)?;

    decode_key(parsed.codec_name(), parsed.public_key(), options)
}
