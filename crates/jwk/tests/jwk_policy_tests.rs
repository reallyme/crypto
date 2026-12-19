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

#[test]
fn raw_public_key_readers_bound_whitespace_before_parsing() {
    use envelopes_jwk::CryptoError;
    let policy: Value = serde_json::from_str(include_str!("../../../vectors/jwk_policy.json"))
        .expect("committed JWK policy vector must parse");
    let mut key = serde_json::to_vec(&policy["valid_jwk"][0]).expect("public key");
    let mut set = serde_json::to_vec(&policy["valid_jwks"][0]).expect("public key set");
    for input in [&mut key, &mut set] {
        input.resize(1_048_576, b' ');
    }
    Jwk::from_json_bytes(&key).expect("key at byte limit");
    Jwks::from_json_bytes(&set).expect("set at byte limit");
    key.push(0xff);
    set.push(0xff);
    let limit = Some(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED);
    assert_eq!(Jwk::from_json_bytes(&key).err(), limit);
    assert_eq!(Jwks::from_json_bytes(&set).err(), limit);
}

#[test]
fn raw_public_key_readers_reject_invalid_bytes_and_trailing_documents() {
    use envelopes_jwk::CryptoError;
    for input in [
        b"\xff".as_slice(),
        br#"{"keys":[]}{}"#,
        br#"{"d":null}"#,
        br#"{"keys":[],"keys":[]}"#,
    ] {
        let malformed = Some(CryptoError::PRIMITIVE_MALFORMED_JSON);
        assert_eq!(Jwk::from_json_bytes(input).err(), malformed);
        assert_eq!(Jwks::from_json_bytes(input).err(), malformed);
    }
}

#[test]
fn jwk_rejects_low_order_x25519_and_non_reduced_ml_kem_akp_keys() {
    use envelopes_jwk::{x25519_public_key_to_jwk, CryptoError, JwkOptions};

    // Low-order Curve25519 points (0, 1, p-1) must be rejected at identity admission.
    let zero_x25519 = [0u8; 32];
    assert_eq!(
        x25519_public_key_to_jwk(&zero_x25519, JwkOptions::default()).err(),
        Some(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY)
    );
    let mut one_x25519 = [0u8; 32];
    one_x25519[0] = 1;
    assert_eq!(
        x25519_public_key_to_jwk(&one_x25519, JwkOptions::default()).err(),
        Some(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY)
    );

    // Non-reduced 12-bit coefficients (>= 3329) must be rejected for ML-KEM & X-Wing.
    let invalid_mlkem768 = codec_base64url::bytes_to_base64url(&[0xffu8; 1184]);
    let invalid_mlkem768_json =
        format!(r#"{{"kty":"AKP","alg":"ML-KEM-768","pub":"{invalid_mlkem768}"}}"#);
    assert_eq!(
        Jwk::from_json_bytes(invalid_mlkem768_json.as_bytes())
            .and_then(|jwk| jwk.public_key_bytes())
            .err(),
        Some(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY)
    );

    let mut invalid_xwing = vec![0x11u8; 1216];
    invalid_xwing[1184..].fill(0);
    let invalid_xwing_b64 = codec_base64url::bytes_to_base64url(&invalid_xwing);
    let invalid_xwing_json =
        format!(r#"{{"kty":"AKP","alg":"X-Wing-768","pub":"{invalid_xwing_b64}"}}"#);
    assert_eq!(
        Jwk::from_json_bytes(invalid_xwing_json.as_bytes())
            .and_then(|jwk| jwk.public_key_bytes())
            .err(),
        Some(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY)
    );
}

#[test]
fn jwks_rejects_deep_extension_nesting_and_jwk_rejects_disallowed_unknown_members() {
    let deep = format!(
        r#"{{"keys":[],"ext":{}{}}}"#,
        "[".repeat(40),
        "]".repeat(40)
    );
    assert!(Jwks::from_json_bytes(deep.as_bytes()).is_err());
    let disallowed = format!(
        r#"{{"kty":"OKP","crv":"Ed25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","bogus":{}{}}}"#,
        "[".repeat(10),
        "]".repeat(10)
    );
    assert!(Jwk::from_json_bytes(disallowed.as_bytes()).is_err());
}

#[test]
fn extension_depth_is_bounded_per_branch_for_keys_and_sets() {
    use envelopes_jwk::CryptoError;

    for depth in [32, 33] {
        for (open, close) in [("[", "]"), (r#"{"nested":"#, "}")] {
            let branch = format!("{}null{}", open.repeat(depth), close.repeat(depth));
            let key = format!(
                r#"{{"x-a":{branch},"kty":"OKP","crv":"Ed25519","x":"bd_77DacquIWpfuZCAps4BN5nYvqANOYBNepDXNQLYI","x-b":{branch}}}"#
            );
            let set = format!(r#"{{"a":{branch},"keys":[],"b":{branch}}}"#);
            let expected = (depth > 32).then_some(CryptoError::PRIMITIVE_MALFORMED_JSON);
            assert_eq!(Jwk::from_json_bytes(key.as_bytes()).err(), expected);
            assert_eq!(Jwks::from_json_bytes(set.as_bytes()).err(), expected);
        }
    }
}
