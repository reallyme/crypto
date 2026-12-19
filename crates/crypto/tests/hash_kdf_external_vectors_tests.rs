// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent NIST and Wycheproof cases through the public binary API.

#![cfg(all(
    feature = "native",
    feature = "operation-response",
    feature = "sha3",
    feature = "hkdf"
))]
#![allow(clippy::expect_used)]

use buffa::{Message, MessageField};
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_algorithm_identifier::Algorithm,
    __buffa::oneof::crypto_operation_request::Operation,
    __buffa::oneof::crypto_operation_response::Outcome,
    __buffa::oneof::crypto_operation_result::Result as ResultBranch, CryptoAlgorithmIdentifier,
    CryptoErrorReason, CryptoHkdfDeriveRequest, CryptoOperationRequest, CryptoOperationResponse,
    CryptoShakeExpandRequest, KdfAlgorithm, ShakeAlgorithm,
};
use crypto_proto::operation_response_wire::decode_operation_response;
use crypto_proto::wire::CryptoWireError;
use reallyme_crypto::hkdf::{
    self, DeriveRequest, HkdfInfo, HkdfInputKeyMaterial, HkdfSalt, HkdfSuite,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Corpus<Case> {
    test_groups: Vec<Group<Case>>,
}

#[derive(Deserialize)]
struct Group<Case> {
    tests: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShakeCase {
    tc_id: u32,
    msg: String,
    len: u32,
    md: String,
    out_len: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HkdfCase {
    tc_id: u32,
    ikm: String,
    salt: String,
    info: String,
    okm: String,
    size: u32,
    result: CaseResult,
}

#[derive(Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum CaseResult {
    Valid,
    Invalid,
}

#[test]
fn nist_byte_aligned_shake_cases_match_the_public_operation() {
    let corpora = [
        (
            ShakeAlgorithm::SHAKE_ALGORITHM_SHAKE128,
            include_str!(
                "../../../vectors/external/nist-acvp/hash/shake-128/internalProjection.json"
            ),
            269,
        ),
        (
            ShakeAlgorithm::SHAKE_ALGORITHM_SHAKE256,
            include_str!(
                "../../../vectors/external/nist-acvp/hash/shake-256/internalProjection.json"
            ),
            41,
        ),
    ];
    for (algorithm, source, count) in corpora {
        let corpus: Corpus<ShakeCase> = serde_json::from_str(source).expect("pinned NIST corpus");
        let mut executed = 0;
        for case in corpus.test_groups.into_iter().flat_map(|group| group.tests) {
            // The public contract absorbs and returns octets. Truncating a
            // bit-oriented test would change the operation being checked.
            if !case.len.is_multiple_of(8) || !case.out_len.is_multiple_of(8) {
                continue;
            }
            let input = decode_hex(&case.msg);
            let expected = decode_hex(&case.md);
            assert_eq!(u32::try_from(input.len()), Ok(case.len / 8));
            assert_eq!(u32::try_from(expected.len()), Ok(case.out_len / 8));
            let response = execute(Operation::ShakeExpand(Box::new(CryptoShakeExpandRequest {
                algorithm: algorithm.into(),
                input: input.into(),
                output_length: Some(case.out_len / 8),
            })));
            assert!(
                matches!(result(&response), Some(ResultBranch::ShakeExpand(expanded))
                if expanded.algorithm.as_known() == Some(algorithm) && expanded.output.as_slice() == expected),
                "NIST {algorithm:?} case {}",
                case.tc_id
            );
            executed += 1;
        }
        assert_eq!(executed, count, "pinned NIST corpus changed");
    }
}

#[test]
#[allow(clippy::panic)]
fn wycheproof_hkdf_sha512_matches_native_and_binary_operation_profiles() {
    let corpus: Corpus<HkdfCase> = serde_json::from_str(include_str!(
        "../../../vectors/external/wycheproof/hkdf_sha512_test.json"
    ))
    .expect("pinned Wycheproof corpus");
    let mut admitted = 0;
    let mut rejected_widths = 0;
    for case in corpus.test_groups.into_iter().flat_map(|group| group.tests) {
        let ikm = decode_hex(&case.ikm);
        let salt = decode_hex(&case.salt);
        let info = decode_hex(&case.info);
        let expected = decode_hex(&case.okm);
        let native_ikm = HkdfInputKeyMaterial::from_slice(&ikm).expect("HKDF input allocation");
        let native_salt =
            (!salt.is_empty()).then(|| HkdfSalt::from_slice(&salt).expect("HKDF input allocation"));
        let native_info = HkdfInfo::from_slice(&info).expect("HKDF input allocation");
        let native = DeriveRequest {
            suite: HkdfSuite::Sha2_512,
            ikm: &native_ikm,
            salt: native_salt.as_ref(),
            info: &native_info,
        };
        match case.size {
            20 => check_native::<20>(&native, &case, &expected),
            32 => check_native::<32>(&native, &case, &expected),
            42 => check_native::<42>(&native, &case, &expected),
            64 => check_native::<64>(&native, &case, &expected),
            80 => check_native::<80>(&native, &case, &expected),
            120 => check_native::<120>(&native, &case, &expected),
            256 => check_native::<256>(&native, &case, &expected),
            16320 => check_native::<16320>(&native, &case, &expected),
            16321 => check_native::<16321>(&native, &case, &expected),
            width => panic!("unexpected corpus width {width}"),
        }

        let algorithm = Algorithm::Kdf(KdfAlgorithm::KDF_ALGORITHM_HKDF_SHA512.into());
        let response = execute(Operation::HkdfDerive(Box::new(CryptoHkdfDeriveRequest {
            algorithm: MessageField::some(CryptoAlgorithmIdentifier {
                algorithm: Some(algorithm.clone()),
            }),
            input_key_material: ikm.into(),
            salt: salt.into(),
            info: info.into(),
            output_length: case.size,
        })));
        if matches!(case.size, 16 | 24 | 32 | 48 | 64) {
            assert_eq!(case.result, CaseResult::Valid);
            assert!(
                matches!(result(&response), Some(ResultBranch::HkdfDerive(derived))
                if derived.algorithm.as_option().and_then(|value| value.algorithm.as_ref()) == Some(&algorithm)
                && derived.output_key_material.as_slice() == expected),
                "Wycheproof case {}",
                case.tc_id
            );
            admitted += 1;
        } else {
            let reason = match response.outcome.as_ref() {
                Some(Outcome::Error(error)) => CryptoWireError::try_from(error.as_ref()).ok(),
                _ => None,
            }
            .map(|error| error.reason());
            assert_eq!(
                reason,
                Some(CryptoErrorReason::CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_PARAMETER),
                "Wycheproof case {} exceeds the wire profile",
                case.tc_id
            );
            rejected_widths += 1;
        }
    }
    assert_eq!((admitted, rejected_widths), (30, 53));
}

fn check_native<const N: usize>(request: &DeriveRequest<'_>, case: &HkdfCase, expected: &[u8]) {
    match case.result {
        CaseResult::Valid => assert_eq!(
            hkdf::derive_hkdf::<N>(request)
                .expect("valid Wycheproof case")
                .as_bytes()
                .as_slice(),
            expected,
            "Wycheproof case {}",
            case.tc_id,
        ),
        CaseResult::Invalid => assert_eq!(
            hkdf::derive_hkdf::<N>(request).err(),
            Some(reallyme_crypto::CryptoError::PRIMITIVE_INVALID_LENGTH),
            "Wycheproof case {}",
            case.tc_id,
        ),
    }
}

fn execute(operation: Operation) -> CryptoOperationResponse {
    let request = CryptoOperationRequest {
        operation: Some(operation),
    };
    let response =
        reallyme_crypto::operation_contract::process_operation_response(&request.encode_to_vec());
    decode_operation_response(&response).expect("typed binary response")
}

fn result(response: &CryptoOperationResponse) -> Option<&ResultBranch> {
    match response.outcome.as_ref() {
        Some(Outcome::Result(result)) => result.result.as_ref(),
        _ => None,
    }
}

fn decode_hex(value: &str) -> Vec<u8> {
    hex::decode(value).expect("valid hexadecimal fixture field")
}
