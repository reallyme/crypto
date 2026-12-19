// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Executable protobuf coverage for the SHAKE expansion contract.

#![cfg(all(feature = "operation-response", feature = "sha3"))]
#![allow(clippy::expect_used)]

use buffa::{EnumValue, Message};
use crypto_core::contract_constants::sha3::SHAKE_EXPAND_MAX_OUTPUT_LENGTH;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_operation_request::Operation,
    __buffa::oneof::crypto_operation_response::Outcome,
    __buffa::oneof::crypto_operation_result::Result as ResultBranch, CryptoErrorReason,
    CryptoOperationRequest, CryptoOperationResponse, CryptoShakeExpandRequest, ShakeAlgorithm,
};
use crypto_proto::operation_response_wire::decode_operation_response;
use crypto_proto::wire::CryptoWireError;
use reallyme_crypto::operation_contract::{
    process_operation_response, process_operation_response_json,
};
use zeroize::Zeroizing;

type NativeShake = fn(&[u8], &mut [u8]);

#[test]
fn binary_response_matches_independent_shake_vectors_and_the_caller_owned_api() {
    // OpenSSL SHAKE digests of the three bytes 61 62 63, with an explicit width.
    let cases: [(ShakeAlgorithm, &str, NativeShake); 2] = [
        (
            ShakeAlgorithm::SHAKE_ALGORITHM_SHAKE128,
            "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
            reallyme_crypto::sha3::shake128_expand_into,
        ),
        (
            ShakeAlgorithm::SHAKE_ALGORITHM_SHAKE256,
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739",
            reallyme_crypto::sha3::shake256_expand_into,
        ),
    ];
    for (algorithm, expected, native_expand) in cases {
        let expected = hex::decode(expected).expect("OpenSSL SHAKE test vector");
        let response = expand(algorithm.into(), b"abc", Some(32));
        assert!(
            matches!(response.outcome.as_ref(), Some(Outcome::Result(result))
            if matches!(result.result.as_ref(), Some(ResultBranch::ShakeExpand(result))
                if result.algorithm.as_known() == Some(algorithm) && result.output.as_slice() == expected))
        );

        let mut borrowed = Zeroizing::new([0_u8; 32]);
        native_expand(b"abc", borrowed.as_mut());
        assert_eq!(borrowed.as_slice(), expected);
    }
}

#[test]
fn output_length_presence_and_bound_are_enforced_before_expansion() {
    let algorithm = ShakeAlgorithm::SHAKE_ALGORITHM_SHAKE256.into();
    let empty = expand(algorithm, b"", Some(0));
    assert!(
        matches!(empty.outcome.as_ref(), Some(Outcome::Result(result))
        if matches!(result.result.as_ref(), Some(ResultBranch::ShakeExpand(result))
            if result.output.is_empty()))
    );

    let limit = u32::try_from(SHAKE_EXPAND_MAX_OUTPUT_LENGTH).expect("wire width");
    let max = expand(algorithm, b"abc", Some(limit));
    assert!(matches!(max.outcome.as_ref(), Some(Outcome::Result(result))
        if matches!(result.result.as_ref(), Some(ResultBranch::ShakeExpand(result))
            if result.output.len() == SHAKE_EXPAND_MAX_OUTPUT_LENGTH)));

    assert_reason(
        &expand(
            algorithm,
            b"",
            Some(limit.checked_add(1).expect("test width")),
        ),
        CryptoErrorReason::CRYPTO_ERROR_REASON_PRIMITIVE_RESOURCE_LIMIT_EXCEEDED,
    );
    assert_reason(
        &expand(algorithm, b"abc", None),
        CryptoErrorReason::CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_PARAMETER,
    );
}

#[test]
fn invalid_selectors_and_secret_bearing_json_fail_closed() {
    for selector in [0, 1234] {
        assert_reason(
            &expand(EnumValue::from(selector), b"abc", Some(32)),
            CryptoErrorReason::CRYPTO_ERROR_REASON_PROVIDER_UNSUPPORTED_ALGORITHM,
        );
    }
    let json =
        process_operation_response_json(br#"{"shakeExpand":{"input":"YWJj","outputLength":32}}"#);
    assert_reason(
        &decode_operation_response(&json).expect("typed JSON failure"),
        CryptoErrorReason::CRYPTO_ERROR_REASON_PROVIDER_UNSUPPORTED_BACKEND,
    );
}

fn expand(
    algorithm: EnumValue<ShakeAlgorithm>,
    input: &[u8],
    output_length: Option<u32>,
) -> CryptoOperationResponse {
    let request = CryptoOperationRequest {
        operation: Some(Operation::ShakeExpand(Box::new(CryptoShakeExpandRequest {
            algorithm,
            input: input.to_vec().into(),
            output_length,
        }))),
    };
    decode_operation_response(&process_operation_response(&request.encode_to_vec()))
        .expect("structured operation response")
}

fn assert_reason(response: &CryptoOperationResponse, expected: CryptoErrorReason) {
    let error = match response.outcome.as_ref() {
        Some(Outcome::Error(error)) => CryptoWireError::try_from(error.as_ref()).ok(),
        _ => None,
    };
    assert_eq!(error.map(|error| error.reason()), Some(expected));
}
