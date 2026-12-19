// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used, missing_docs)]

use envelopes_jwk::{ed25519_public_key_to_jwk, CryptoError, Jwk, JwkOptions, Jwks};

#[test]
fn jwks_wraps_public_keys() {
    let public_key =
        codec_base64url::base64url_to_bytes("bd_77DacquIWpfuZCAps4BN5nYvqANOYBNepDXNQLYI").unwrap();
    let ed25519 = ed25519_public_key_to_jwk(&public_key, JwkOptions::default()).unwrap();
    let jwks = Jwks::new(vec![Jwk::Okp(ed25519.into())]).unwrap();

    let encoded = serde_json::to_string(&jwks).unwrap();
    let decoded: Jwks = serde_json::from_str(&encoded).unwrap();

    assert_eq!(decoded.keys().len(), 1);
    assert_eq!(decoded.keys()[0].public_key_bytes().unwrap(), public_key);
}

#[test]
fn public_key_extractor_rejects_malformed_akp_key() {
    let jwk = Jwk::Akp(envelopes_jwk::AkpJwk {
        kty: "AKP".into(),
        alg: "ML-DSA-44".into(),
        public_key: "AA".into(),
        use_: None,
        kid: None,
    });

    assert_eq!(
        jwk.public_key_bytes(),
        Err(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY)
    );
}

#[test]
fn public_key_extractor_rejects_wrong_ed25519_length() {
    let value = serde_json::json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": "AQID"
    });
    let jwk: Jwk = serde_json::from_value(value).unwrap();

    assert_eq!(
        jwk.public_key_bytes(),
        Err(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY)
    );
}

#[test]
fn public_jwk_deserialization_rejects_private_key_members() {
    for private_member in [
        "d",
        "p",
        "q",
        "dp",
        "dq",
        "qi",
        "oth",
        "k",
        "priv",
        "privateKey",
        "secretKey",
    ] {
        let mut value = serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        });
        value[private_member] = serde_json::Value::String("redacted-test-value".into());

        assert!(serde_json::from_value::<Jwk>(value).is_err());
    }
}

#[test]
fn public_jwk_deserialization_keeps_benign_extensions_compatible() {
    let value = serde_json::json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "x-reallyme-future": "compatible"
    });

    assert!(serde_json::from_value::<Jwk>(value).is_ok());
}

#[test]
fn null_private_members_are_rejected_by_generic_and_concrete_jwk_parsers() {
    use envelopes_jwk::{AkpJwk, EcJwk, OkpJwk};

    for member in [
        "d",
        "p",
        "q",
        "dp",
        "dq",
        "qi",
        "oth",
        "k",
        "priv",
        "privateKey",
        "secretKey",
    ] {
        for mut value in [
            serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "AA"}),
            serde_json::json!({"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}),
            serde_json::json!({"kty": "AKP", "alg": "ML-DSA-44", "pub": "AA"}),
        ] {
            value[member] = serde_json::Value::Null;
            assert!(serde_json::from_value::<Jwk>(value.clone()).is_err());
            assert!(serde_json::from_value::<OkpJwk>(value.clone()).is_err());
            assert!(serde_json::from_value::<EcJwk>(value.clone()).is_err());
            assert!(serde_json::from_value::<AkpJwk>(value).is_err());
        }
    }
}

#[test]
fn private_member_is_rejected_before_its_value_is_deserialized() {
    // The deliberately unfinished string proves rejection occurs at the field
    // name, before unescaping or allocating the private member's value.
    let error = serde_json::from_str::<Jwk>(r#"{"d":"\u0041"#).unwrap_err();
    assert!(error
        .to_string()
        .starts_with(&CryptoError::PRIMITIVE_INVALID_PARAMETER.to_string()));
}

#[test]
fn jwks_rejects_the_first_excess_key_before_reading_its_data() {
    let key = r#"{"kty":"OKP","crv":"Ed25519","x":"bd_77DacquIWpfuZCAps4BN5nYvqANOYBNepDXNQLYI"}"#;
    let keys = vec![key; 1024].join(",");
    let exact = format!(r#"{{"keys":[{keys}]}}"#);
    let parsed = serde_json::from_str::<Jwks>(&exact).unwrap();
    assert_eq!(parsed.keys().len(), 1024);
    let bounded = Jwks::new(parsed.into_keys()).unwrap();
    assert_eq!(serde_json::to_string(&bounded).unwrap(), exact);
    let mut over_limit = bounded.into_keys();
    over_limit.push(serde_json::from_str::<Jwk>(key).unwrap());
    assert_eq!(
        Jwks::new(over_limit).unwrap_err(),
        CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED
    );
    let excess = format!(r#"{{"keys":[{keys},{key}]}}"#);
    assert!(serde_json::from_str::<Jwks>(&excess).is_err());
    // Even an incomplete key must hit the count limit before its contents.
    let truncated = format!(r#"{{"keys":[{keys},{{"#);
    let error = serde_json::from_str::<Jwks>(&truncated).unwrap_err();
    assert!(error
        .to_string()
        .starts_with(&CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED.to_string()));
}
