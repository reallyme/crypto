// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]

use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_operation_request::Operation, CryptoOperationRequest,
    CryptoShakeExpandRequest, ShakeAlgorithm,
};
use crypto_proto::wire::encode_protobuf;
use libfuzzer_sys::fuzz_target;
use reallyme_crypto::operation_contract::{
    process_operation_response, process_operation_response_json,
};

fuzz_target!(|data: &[u8]| {
    let binary_response = process_operation_response(data);
    let _binary_len = binary_response.len();
    let json_envelope = process_operation_response_json(data);
    let _json_len = json_envelope.len();
    exercise_shake_widths(data);
});

fn exercise_shake_widths(data: &[u8]) {
    let Some((&mode, input)) = data.split_first() else {
        return;
    };
    let algorithm = match mode & 3 {
        0 => ShakeAlgorithm::SHAKE_ALGORITHM_SHAKE128.into(),
        1 => ShakeAlgorithm::SHAKE_ALGORITHM_SHAKE256.into(),
        2 => ShakeAlgorithm::SHAKE_ALGORITHM_UNSPECIFIED.into(),
        _ => i32::MAX.into(),
    };
    let output_length = match (mode >> 2) & 3 {
        0 => None,
        1 => Some(0),
        2 => Some(u32::MAX),
        // Include successful expansion beyond one Keccak rate block without
        // making allocation size dominate a fuzz iteration.
        _ => u32::try_from(input.len().min(512)).ok(),
    };
    let (input, _) = input.split_at(input.len().min(4096));
    let request = CryptoOperationRequest {
        operation: Some(Operation::ShakeExpand(Box::new(CryptoShakeExpandRequest {
            algorithm,
            input: input.to_vec().into(),
            output_length,
        }))),
    };
    if let Ok(encoded) = encode_protobuf(&request) {
        let _ = process_operation_response(&encoded);
    }
}
