// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{canonicalize_jwk, CryptoError};
use crate::jwk::{OkpJwk, PublicKeyJson};

fn key() -> OkpJwk {
    OkpJwk {
        kty: "OKP".into(),
        crv: "Ed25519".into(),
        x: "bd_77DacquIWpfuZCAps4BN5nYvqANOYBNepDXNQLYI".into(),
        alg: None,
        use_: None,
        kid: None,
    }
}

#[test]
fn partial_writer_failures_are_internal() {
    let mut output = zeroize::Zeroizing::new([0u8; 1]);
    assert_eq!(
        key().write_json(&mut output[..]),
        Err(CryptoError::BACKEND_INTERNAL)
    );
    assert_eq!(output[0], b'{');
}

#[test]
fn caller_noncharacters_are_invalid_encoding() {
    let mut jwk = key();
    jwk.kid = Some("\u{fdd0}".into());
    assert_eq!(
        canonicalize_jwk(&jwk),
        Err(CryptoError::PRIMITIVE_INVALID_ENCODING)
    );
}
