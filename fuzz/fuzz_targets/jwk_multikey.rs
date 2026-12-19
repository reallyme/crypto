// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fuzz public JWK and multikey parsers reached from untrusted application
//! input. Property: malformed JSON, unknown algorithms, invalid base encodings,
//! and malformed multikey strings must fail closed without panicking.

#![no_main]

use envelopes_jwk::{Jwk, JwkOptions, Jwks};
use envelopes_jwk_multikey::{jwk_to_multikey, multikey_to_jwk};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(jwk) = Jwk::from_json_bytes(data) {
        let _ = jwk.public_key_bytes();
        let _ = jwk_to_multikey(&jwk);
    }

    if let Ok(jwks) = Jwks::from_json_bytes(data) {
        for jwk in jwks.into_keys() {
            let _ = jwk.public_key_bytes();
            let _ = jwk_to_multikey(&jwk);
        }
    }

    if let Ok(input) = core::str::from_utf8(data) {
        let _ = multikey_to_jwk(input, JwkOptions::default());
    }
});
