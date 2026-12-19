// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used, missing_docs)]

use envelopes_jwk::{Jwk, Jwks};
use serde_json::Value;

#[test]
fn shared_jwk_metadata_policy() {
    let policy: Value = serde_json::from_str(include_str!("../../../vectors/jwk_policy.json"))
        .expect("committed JWK policy vector must parse");
    for value in policy["valid_jwk"]
        .as_array()
        .expect("valid JWK cases must be an array")
    {
        let jwk: Jwk = serde_json::from_value(value.clone()).expect("valid JWK must parse");
        jwk.public_key_bytes().expect("valid JWK must decode");
    }
    for case in policy["null_metadata_jwk"]
        .as_array()
        .expect("null metadata cases must be an array")
    {
        let with_null: Jwk = serde_json::from_value(case["with_null"].clone())
            .expect("optional null metadata must parse");
        let without_null: Jwk = serde_json::from_value(case["without_null"].clone())
            .expect("absent metadata must parse");
        assert_eq!(
            with_null
                .public_key_bytes()
                .expect("null metadata key must decode"),
            without_null
                .public_key_bytes()
                .expect("absent metadata key must decode"),
        );
        assert_eq!(
            serde_json::to_value(&with_null).expect("public JWK must serialize"),
            serde_json::to_value(&without_null).expect("public JWK must serialize"),
        );
    }
    for value in policy["invalid_jwk_json"]
        .as_array()
        .expect("invalid raw JSON cases must be an array")
    {
        assert!(
            serde_json::from_str::<Jwk>(value.as_str().expect("JSON case must be a string"))
                .is_err()
        );
    }
    for value in policy["invalid_jwk"]
        .as_array()
        .expect("invalid JWK cases must be an array")
    {
        let rejected = serde_json::from_value::<Jwk>(value.clone())
            .map(|jwk| jwk.public_key_bytes().is_err())
            .unwrap_or(true);
        assert!(rejected, "invalid JWK must be rejected");
    }
    for value in policy["valid_jwks"]
        .as_array()
        .expect("valid JWKS cases must be an array")
    {
        let keys: Jwks = serde_json::from_value(value.clone()).expect("valid JWKS must parse");
        assert_eq!(keys.keys().len(), 1);
        keys.keys()[0]
            .public_key_bytes()
            .expect("valid JWKS key must decode");
    }
}

#[test]
fn jwks_rejects_duplicate_decoded_names_including_extensions() {
    for input in [
        r#"{"keys":[],"k\u0065ys":[]}"#,
        r#"{"issuer":null,"keys":[],"issu\u0065r":"different"}"#,
        r#"{"keys":[],"extra":{},"extra":null}"#,
    ] {
        assert!(serde_json::from_str::<Jwks>(input).is_err());
    }
}

#[test]
fn jwks_counts_extensions_and_nulls_toward_the_member_limit() {
    let mut members = String::from(r#""keys":[]"#);
    for name in 'a'..='o' {
        members.push_str(&format!(r#","{name}":null"#));
    }
    let at_limit = format!("{{{members}}}");
    let set = serde_json::from_str::<Jwks>(&at_limit).expect("16 distinct set members");
    assert!(set.keys().is_empty());
    let surplus = format!(r#"{{{members},"extra":null}}"#);
    assert!(serde_json::from_str::<Jwks>(&surplus).is_err());
}
