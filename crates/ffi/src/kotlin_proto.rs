// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! JNI bridge for the Kotlin protobuf process lane.
#![allow(unsafe_code)]

//! JNI bridge for the Kotlin executable protobuf boundary.
//!
//! Kotlin receives raw binary protobuf operation output; operation failures
//! remain in generated protobuf messages instead of being translated into a
//! second JNI exception vocabulary.

use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_operation_response::Outcome as CryptoOperationOutcome,
    CryptoErrorReason, CryptoOperationResponse,
};
use crypto_proto::operation_response_wire::{
    encode_operation_response_or_error, MAX_CRYPTO_OPERATION_RESPONSE_BYTES,
};
use crypto_proto::wire::{
    CryptoWireError, CryptoWireErrorBranch, MAX_CRYPTO_PROTO_JSON_BYTES,
    MAX_CRYPTO_PROTO_MESSAGE_BYTES,
};
use jni::objects::{JByteArray, JClass};
use jni::sys::jbyteArray;
use jni::{EnvUnowned, Outcome};
use reallyme_crypto::operation_contract::{
    process_operation_response as process_operation_response_request,
    process_operation_response_json as process_operation_response_json_request,
};
use std::ptr;
use zeroize::Zeroizing;

type ProcessOperationFunction = fn(&[u8]) -> Zeroizing<Vec<u8>>;

include!("gen/kotlin_proto.rs");

fn process_operation_response<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    request: JByteArray<'local>,
    max_request_len: usize,
    max_output_len: usize,
    process: ProcessOperationFunction,
) -> jbyteArray {
    let outcome = env.with_env(|env| -> jni::errors::Result<jbyteArray> {
        let request_len = match request.len(env) {
            Ok(value) => value,
            Err(_) => return throw_provider_failure(env),
        };
        if request_len > max_request_len {
            // Avoid copying an attacker-sized managed array or allocating a
            // sentinel request buffer in native memory.
            let output = oversized_request_error_response();
            if output.is_empty() || output.len() > max_output_len {
                return throw_provider_failure(env);
            }
            return env
                .byte_array_from_slice(output.as_slice())
                .map(|value| value.into_raw());
        }
        let request = match env.convert_byte_array(&request) {
            Ok(value) => Zeroizing::new(value),
            Err(_) => return throw_provider_failure(env),
        };
        // The primary JNI route calls the canonical Rust operation boundary
        // directly. This avoids C ABI probe/fill semantics and executes future
        // randomized or expensive operations exactly once.
        let output = process(request.as_slice());
        if output.is_empty() || output.len() > max_output_len {
            return throw_provider_failure(env);
        }
        env.byte_array_from_slice(output.as_slice())
            .map(|value| value.into_raw())
    });

    match outcome.into_outcome() {
        Outcome::Ok(value) => value,
        Outcome::Err(_) | Outcome::Panic(_) => {
            throw_provider_failure_if_clear(&mut env);
            ptr::null_mut()
        }
    }
}

fn oversized_request_error_response() -> Zeroizing<Vec<u8>> {
    let error = match CryptoWireError::try_new(
        CryptoWireErrorBranch::Primitive,
        CryptoErrorReason::CRYPTO_ERROR_REASON_PRIMITIVE_RESOURCE_LIMIT_EXCEEDED,
    ) {
        Ok(error) => error,
        Err(_) => CryptoWireError::malformed_protobuf(),
    };
    let response = CryptoOperationResponse {
        outcome: Some(CryptoOperationOutcome::Error(Box::new(error.to_proto()))),
    };
    encode_operation_response_or_error(&response)
}

fn throw_provider_failure<T>(env: &mut jni::Env<'_>) -> jni::errors::Result<T> {
    if !env.exception_check() {
        env.throw_new_void(jni::jni_str!(
            "me/really/crypto/ReallyMeCryptoException$ProviderFailure"
        ))?;
    }
    Err(jni::errors::Error::JavaException)
}

fn throw_provider_failure_if_clear(env: &mut EnvUnowned<'_>) {
    let _outcome = env.with_env(|env| -> jni::errors::Result<()> {
        if !env.exception_check() {
            env.throw_new_void(jni::jni_str!(
                "me/really/crypto/ReallyMeCryptoException$ProviderFailure"
            ))?;
        }
        Ok(())
    });
}
