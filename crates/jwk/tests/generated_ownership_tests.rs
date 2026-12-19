// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ownership and redaction guarantees for generated public keys.

use envelopes_jwk::{AkpJwk, EcJwk, Jwk, JwkOptions, Jwks, OkpJwk};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[test]
fn generated_key_owners_are_guarded_and_do_not_disclose_identifiers() {
    fn guarded<T: ZeroizeOnDrop + Zeroize>() {}
    guarded::<JwkOptions>();
    guarded::<Jwk>();
    guarded::<Jwks>();
    guarded::<OkpJwk>();
    guarded::<EcJwk>();
    guarded::<AkpJwk>();
    let mut options = JwkOptions {
        kid: Some("sensitive-example".to_owned()),
        ..Default::default()
    };
    assert!(!format!("{options:?}").contains("sensitive-example"));
    options.zeroize();
    assert!(options.kid.is_none());
}
