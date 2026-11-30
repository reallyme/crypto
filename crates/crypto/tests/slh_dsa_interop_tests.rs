// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent OpenSSL known answers at the Rust and protobuf signature boundaries.

#![cfg(all(
    feature = "native",
    feature = "slh-dsa",
    feature = "operation-response"
))]
#![allow(clippy::expect_used, clippy::panic)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use buffa::{Enumeration, Message, MessageField};
use crypto_core::convert::{signature_algorithm_to_proto, slh_dsa_algorithm_from_proto};
use crypto_core::{Algorithm, CryptoError};
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_algorithm_identifier::Algorithm as AlgorithmBranch,
    __buffa::oneof::crypto_operation_request::Operation,
    __buffa::oneof::crypto_operation_response::Outcome,
    __buffa::oneof::crypto_operation_result::Result as OperationResult, CryptoAlgorithmIdentifier,
    CryptoKeyAlgorithmIdentifier, CryptoOperationRequest, CryptoSignatureVerifyRequest,
    CryptoVerificationStatus, KeyAlgorithm, SignatureAlgorithm,
};
use crypto_proto::operation_response_wire::decode_operation_response;
use reallyme_crypto::operations::signature;
use serde::Deserialize;
use std::collections::BTreeSet;
use zeroize::Zeroizing;

#[derive(Deserialize)]
struct Fixture {
    message: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    algorithm: String,
    keygen_seeds: String,
    public_key: String,
    secret_key: String,
    signature: String,
}

fn decode(encoded: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .expect("valid fixture encoding")
}

fn request_status(
    suite: SignatureAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Option<CryptoVerificationStatus> {
    let request = CryptoOperationRequest {
        operation: Some(Operation::SignatureVerify(Box::new(
            CryptoSignatureVerifyRequest {
                algorithm: MessageField::some(CryptoAlgorithmIdentifier {
                    algorithm: Some(AlgorithmBranch::Signature(suite.into())),
                }),
                public_key: public_key.to_vec().into(),
                message: message.to_vec().into(),
                signature: signature.to_vec().into(),
            },
        ))),
    };
    let bytes = request.encode_to_vec();
    let response = reallyme_crypto::operation_contract::process_operation_response(&bytes);
    let result = decode_operation_response(&response).expect("typed response");
    let Some(Outcome::Result(result)) = &result.outcome else {
        return None;
    };
    match &result.result {
        Some(OperationResult::SignatureVerify(result)) => result.status.as_known(),
        _ => None,
    }
}

#[test]
fn openssl_pure_slh_dsa_vectors_reach_dispatch_and_protobuf_for_every_suite() {
    let fixture: Fixture =
        serde_json::from_str(include_str!("../../../vectors/slh_dsa_openssl_pure.json"))
            .expect("OpenSSL fixture parses");
    let message = decode(&fixture.message);
    let expected_suites = SignatureAlgorithm::values()
        .iter()
        .filter_map(|suite| {
            slh_dsa_algorithm_from_proto(suite.to_i32())
                .ok()
                .map(|algorithm| (algorithm.as_str(), (algorithm, *suite)))
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(expected_suites.len(), 12);
    let mut covered = BTreeSet::new();
    for vector in fixture.vectors {
        let &(algorithm, suite) = expected_suites
            .get(vector.algorithm.as_str())
            .expect("fixture names a schema-defined SLH-DSA suite");
        assert_eq!(signature_algorithm_to_proto(algorithm), Some(suite));
        assert!(covered.insert(algorithm.as_str()));
        let key = KeyAlgorithm::from(algorithm);
        assert_eq!(
            Algorithm::try_from(&CryptoKeyAlgorithmIdentifier {
                algorithm: key.into()
            }),
            Ok(algorithm)
        );

        let sizes = algorithm.slh_dsa_sizes().expect("SLH-DSA widths");
        let public = decode(&vector.public_key);
        let secret = Zeroizing::new(decode(&vector.secret_key));
        let seeds = Zeroizing::new(decode(&vector.keygen_seeds));
        let mut expected_signature = decode(&vector.signature);
        assert_eq!(public.len(), sizes.public_key);
        assert_eq!(secret.len(), sizes.secret_key);
        assert_eq!(expected_signature.len(), sizes.signature);

        // Exercise the native signing and seed-derivation routes at both new key
        // widths. The optimized WASM suite checks byte parity for all 12 sets.
        if matches!(
            algorithm,
            Algorithm::SlhDsaSha2_192s | Algorithm::SlhDsaShake256f
        ) {
            let derived =
                signature::derive_key_pair(algorithm, &seeds).expect("FIPS seed derivation");
            assert_eq!(derived.public_key, public);
            assert_eq!(derived.secret_key.as_slice(), secret.as_slice());
            assert_eq!(
                signature::sign(algorithm, &secret, &message)
                    .expect("deterministic pure signature"),
                expected_signature
            );
        }
        assert_eq!(
            request_status(suite, &public, &message, &expected_signature),
            Some(CryptoVerificationStatus::CRYPTO_VERIFICATION_STATUS_VALID)
        );

        let bad_seed_len = seeds.len().checked_sub(1).expect("nonempty seeds");
        assert!(matches!(
            signature::derive_key_pair(algorithm, &seeds[..bad_seed_len]),
            Err(CryptoError::PRIMITIVE_INVALID_KEY)
        ));
        assert_eq!(
            signature::verify(algorithm, &[], &message, &expected_signature),
            Err(CryptoError::PRIMITIVE_INVALID_KEY)
        );
        let oversized_len = sizes
            .signature
            .checked_add(1)
            .expect("bounded SLH-DSA signature");
        assert_eq!(
            signature::verify(algorithm, &public, &message, &vec![0; oversized_len]),
            Err(CryptoError::PRIMITIVE_INVALID_SIGNATURE)
        );
        let sig_end = expected_signature
            .len()
            .checked_sub(1)
            .expect("nonempty signature");
        assert_eq!(
            signature::verify(algorithm, &public, &message, &expected_signature[..sig_end]),
            Err(CryptoError::PRIMITIVE_INVALID_SIGNATURE)
        );
        // The corresponding set in the other hash family has identical widths.
        let other_family = if let Some(suffix) = vector.algorithm.strip_prefix("SLH-DSA-SHA2-") {
            ["SLH-DSA-SHAKE-", suffix].concat()
        } else {
            let suffix = vector
                .algorithm
                .strip_prefix("SLH-DSA-SHAKE-")
                .expect("SHAKE parameter set");
            ["SLH-DSA-SHA2-", suffix].concat()
        };
        let &(wrong, _) = expected_suites
            .get(other_family.as_str())
            .expect("paired parameter set");
        assert_eq!(
            signature::verify(wrong, &public, &message, &expected_signature),
            Err(CryptoError::PRIMITIVE_INVALID_SIGNATURE)
        );
        expected_signature[0] ^= 1;
        assert_eq!(
            request_status(suite, &public, &message, &expected_signature),
            Some(CryptoVerificationStatus::CRYPTO_VERIFICATION_STATUS_INVALID)
        );
    }
    assert_eq!(covered, expected_suites.keys().copied().collect());
    for unknown in [0, 100, 1112, i32::MAX] {
        assert!(slh_dsa_algorithm_from_proto(unknown).is_err());
    }
}
