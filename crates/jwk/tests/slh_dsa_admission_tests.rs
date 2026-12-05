// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SLH-DSA public JWK admission on native and Wasm.

use codec_base64url::bytes_to_base64url;
use crypto_proto::generated::proto::reallyme::crypto::v1::KeyAlgorithm;
#[cfg(feature = "proto")]
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::public_jwk::Key, PublicAkpJwk, PublicJwk,
};
#[cfg(feature = "proto")]
use envelopes_jwk::proto_options::ProtectedJwk;
use envelopes_jwk::{public_key_bytes_from_jwk, AkpJwk, Jwk, JwtError};

const CASES: [(&str, usize, KeyAlgorithm); 12] = [
    (
        "SLH-DSA-SHA2-128s",
        32,
        KeyAlgorithm::KEY_ALGORITHM_SLH_DSA_SHA2_128S,
    ),
    (
        "SLH-DSA-SHA2-128f",
        32,
        KeyAlgorithm::KEY_ALGORITHM_SLH_DSA_SHA2_128F,
    ),
    (
        "SLH-DSA-SHA2-192s",
        48,
        KeyAlgorithm::KEY_ALGORITHM_SLH_DSA_SHA2_192S,
    ),
    (
        "SLH-DSA-SHA2-192f",
        48,
        KeyAlgorithm::KEY_ALGORITHM_SLH_DSA_SHA2_192F,
    ),
    (
        "SLH-DSA-SHA2-256s",
        64,
        KeyAlgorithm::KEY_ALGORITHM_SLH_DSA_SHA2_256S,
    ),
    (
        "SLH-DSA-SHA2-256f",
        64,
        KeyAlgorithm::KEY_ALGORITHM_SLH_DSA_SHA2_256F,
    ),
    (
        "SLH-DSA-SHAKE-128s",
        32,
        KeyAlgorithm::KEY_ALGORITHM_SLH_DSA_SHAKE_128S,
    ),
    (
        "SLH-DSA-SHAKE-128f",
        32,
        KeyAlgorithm::KEY_ALGORITHM_SLH_DSA_SHAKE_128F,
    ),
    (
        "SLH-DSA-SHAKE-192s",
        48,
        KeyAlgorithm::KEY_ALGORITHM_SLH_DSA_SHAKE_192S,
    ),
    (
        "SLH-DSA-SHAKE-192f",
        48,
        KeyAlgorithm::KEY_ALGORITHM_SLH_DSA_SHAKE_192F,
    ),
    (
        "SLH-DSA-SHAKE-256s",
        64,
        KeyAlgorithm::KEY_ALGORITHM_SLH_DSA_SHAKE_256S,
    ),
    (
        "SLH-DSA-SHAKE-256f",
        64,
        KeyAlgorithm::KEY_ALGORITHM_SLH_DSA_SHAKE_256F,
    ),
];

fn akp(alg: &str, public_key: &[u8], usage: Option<&str>) -> AkpJwk {
    AkpJwk {
        kty: "AKP".to_owned(),
        alg: alg.to_owned(),
        public_key: bytes_to_base64url(public_key),
        use_: usage.map(str::to_owned),
        kid: None,
    }
}

fn assert_rejected(akp: AkpJwk, error: JwtError, context: &str) {
    let jwk = Jwk::Akp(akp);
    assert_eq!(public_key_bytes_from_jwk(&jwk), Err(error), "{context}");
    #[cfg(feature = "proto")]
    assert_eq!(ProtectedJwk::try_from(jwk).err(), Some(error), "{context}");
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn all_pure_labels_admit_exact_public_keys_with_optional_signature_use() -> Result<(), JwtError> {
    for (alg, length, _) in CASES {
        let public_key = vec![0xfb; length];
        for usage in [None, Some("sig")] {
            let jwk = Jwk::Akp(akp(alg, &public_key, usage));
            assert_eq!(public_key_bytes_from_jwk(&jwk)?, public_key, "{alg}");
            #[cfg(feature = "proto")]
            {
                let owner = ProtectedJwk::try_from(jwk)?;
                assert_eq!(owner.as_jwk().public_key_bytes()?, public_key, "{alg}");
                assert!(matches!(owner.as_jwk(), Jwk::Akp(akp)
                    if akp.alg == alg && akp.use_.as_deref() == usage));
            }
        }
    }
    Ok(())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn slh_dsa_jwks_reject_invalid_type_label_and_usage() {
    for (alg, length, _) in CASES {
        let public_key = vec![0; length];
        let mut wrong_type = akp(alg, &public_key, Some("sig"));
        wrong_type.kty = "OKP".to_owned();
        assert_rejected(wrong_type, JwtError::PRIMITIVE_INVALID_PARAMETER, alg);

        for usage in ["enc", "SIG", ""] {
            assert_rejected(
                akp(alg, &public_key, Some(usage)),
                JwtError::PRIMITIVE_INVALID_PARAMETER,
                alg,
            );
        }
    }
    for alg in [
        "",
        "HashSLH-DSA-SHA2-128s",
        "SLH-DSA-SHA2-128S",
        "SLH-DSA-SHAKE-256f ",
        "SLH-DSA-SHAKE-192x",
    ] {
        assert_rejected(
            akp(alg, &[0; 32], Some("sig")),
            JwtError::PROVIDER_UNSUPPORTED_ALGORITHM,
            alg,
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn slh_dsa_jwks_reject_wrong_lengths_and_noncanonical_base64url() {
    for (alg, length, _) in CASES {
        for invalid_length in [0, 31, 32, 33, 47, 48, 49, 63, 64, 65, 4_096] {
            if invalid_length != length {
                assert_rejected(
                    akp(alg, &vec![0; invalid_length], None),
                    JwtError::PRIMITIVE_INVALID_PUBLIC_KEY,
                    alg,
                );
            }
        }

        let valid = akp(alg, &vec![0; length], None);
        for invalid_symbol in ["+", "/", "=", " "] {
            let mut invalid = valid.clone();
            invalid.public_key.replace_range(..1, invalid_symbol);
            assert_rejected(invalid, JwtError::PRIMITIVE_INVALID_PUBLIC_KEY, alg);
        }
        if !length.is_multiple_of(3) {
            let mut padded = valid.clone();
            let padding = if length % 3 == 1 { "==" } else { "=" };
            padded.public_key.push_str(padding);
            assert_rejected(padded, JwtError::PRIMITIVE_INVALID_PUBLIC_KEY, alg);

            // The final sextet of the all-zero fixture has unused bits. An
            // alias that sets one of those bits would decode to the same key.
            let mut invalid = valid;
            assert_eq!(invalid.public_key.pop(), Some('A'));
            invalid.public_key.push('B');
            assert_rejected(invalid, JwtError::PRIMITIVE_INVALID_PUBLIC_KEY, alg);
        }
    }
}

#[cfg(feature = "proto")]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn typed_slh_dsa_jwks_preserve_parameter_sets_and_validate_members() -> Result<(), JwtError> {
    for (alg, length, identity) in CASES {
        let public_key = vec![0xfb; length];
        let encoded = bytes_to_base64url(&public_key).into_bytes();
        let wire_key = |public_key_base64url: Vec<u8>, usage: Option<&[u8]>| PublicJwk {
            key: Some(Key::Akp(Box::new(PublicAkpJwk {
                key_algorithm: identity.into(),
                public_key_base64url: public_key_base64url.into(),
                kid: None,
                usage: usage.map(|bytes| bytes.to_vec().into()),
            }))),
        };
        for usage in [None, Some(b"sig".as_slice())] {
            let wire = wire_key(encoded.clone(), usage);
            let owner = ProtectedJwk::try_from(&wire)?;
            assert_eq!(owner.as_jwk().public_key_bytes()?, public_key, "{alg}");
            assert!(matches!(owner.as_jwk(), Jwk::Akp(akp) if akp.alg == alg));
            assert_eq!(PublicJwk::try_from(owner.as_jwk())?, wire, "{alg}");
        }

        for invalid in [vec![b'+'; encoded.len()], vec![b'A'; 4_096]] {
            assert_eq!(
                ProtectedJwk::try_from(&wire_key(invalid, Some(b"sig"))).err(),
                Some(JwtError::PRIMITIVE_INVALID_PUBLIC_KEY),
                "{alg}"
            );
        }

        assert_eq!(
            ProtectedJwk::try_from(&wire_key(vec![0xff; encoded.len()], None)).err(),
            Some(JwtError::PRIMITIVE_INVALID_ENCODING),
            "{alg}"
        );
        assert_eq!(
            ProtectedJwk::try_from(&wire_key(encoded, Some(b"enc"))).err(),
            Some(JwtError::PRIMITIVE_INVALID_PARAMETER),
            "{alg}"
        );
    }
    Ok(())
}

#[cfg(feature = "proto")]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn protected_json_admits_only_valid_slh_dsa_jwks() -> Result<(), serde_json::Error> {
    use serde_json::json;

    for (alg, length, _) in CASES {
        let public_key = vec![0xfb; length];
        let valid = json!({
            "kty": "AKP",
            "alg": alg,
            "pub": bytes_to_base64url(&public_key),
            "use": "sig",
        });
        let owner: ProtectedJwk = serde_json::from_str(&valid.to_string())?;
        assert_eq!(owner.as_jwk().public_key_bytes(), Ok(public_key), "{alg}");

        for (member, value) in [
            ("kty", json!("OKP")),
            ("alg", json!(null)),
            ("use", json!("enc")),
            ("pub", json!("+")),
        ] {
            let mut invalid = valid.clone();
            invalid[member] = value;
            assert!(
                serde_json::from_str::<ProtectedJwk>(&invalid.to_string()).is_err(),
                "{alg} {member}"
            );
        }
    }
    Ok(())
}
