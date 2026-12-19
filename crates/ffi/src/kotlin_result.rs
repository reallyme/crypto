// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compact JNI result envelope shared by Kotlin native providers.
//!
//! JNI methods return a byte array containing a signed 32-bit status followed by
//! optional result bytes. This avoids constructing JVM objects in Rust while
//! still making every native failure explicit and deterministic.

use crate::status::{
    CryptoStatus, CRYPTO_AUTHENTICATION_FAILED, CRYPTO_BUFFER_TOO_SMALL, CRYPTO_INTERNAL_ERROR,
    CRYPTO_INVALID_ARGUMENT, CRYPTO_INVALID_CIPHERTEXT, CRYPTO_INVALID_KEY,
    CRYPTO_INVALID_SIGNATURE, CRYPTO_OK,
};
use jni::objects::JByteArray;
use jni::sys::jbyteArray;
use jni::{Env, EnvUnowned, Outcome};
use zeroize::{Zeroize, Zeroizing};

include!("gen/kotlin_result.rs");

const STATUS_LEN: usize = core::mem::size_of::<jni::sys::jint>();

/// Kotlin native status for authenticated decryption failures.
pub use crypto_core::contract_constants::kotlin_native_status::KOTLIN_NATIVE_AUTHENTICATION_FAILED;
/// Kotlin native status for backend failures that must not expose internals.
pub use crypto_core::contract_constants::kotlin_native_status::KOTLIN_NATIVE_BACKEND_INTERNAL;
/// Kotlin native status for malformed, unsupported, or invalid caller input.
pub use crypto_core::contract_constants::kotlin_native_status::KOTLIN_NATIVE_INVALID_INPUT;
/// Kotlin native status for signature verification failures.
pub use crypto_core::contract_constants::kotlin_native_status::KOTLIN_NATIVE_INVALID_SIGNATURE;
/// Kotlin native status for successful operation results.
pub use crypto_core::contract_constants::kotlin_native_status::KOTLIN_NATIVE_OK;

/// Maps C ABI status values to the deterministic Kotlin native status domain.
pub(crate) fn status_from_crypto_status(status: CryptoStatus) -> i32 {
    match status {
        CRYPTO_OK => KOTLIN_NATIVE_OK,
        CRYPTO_INVALID_ARGUMENT | CRYPTO_INVALID_KEY | CRYPTO_INVALID_CIPHERTEXT => {
            KOTLIN_NATIVE_INVALID_INPUT
        }
        CRYPTO_AUTHENTICATION_FAILED => KOTLIN_NATIVE_AUTHENTICATION_FAILED,
        CRYPTO_INVALID_SIGNATURE => KOTLIN_NATIVE_INVALID_SIGNATURE,
        // JNI wrappers size their own native output buffers. A too-small status
        // here means the wrapper contract drifted, not that the caller supplied
        // invalid input.
        CRYPTO_BUFFER_TOO_SMALL => KOTLIN_NATIVE_BACKEND_INTERNAL,
        CRYPTO_INTERNAL_ERROR => KOTLIN_NATIVE_BACKEND_INTERNAL,
        _ => KOTLIN_NATIVE_BACKEND_INTERNAL,
    }
}

pub(crate) fn ok_result<'local>(
    env: &mut Env<'local>,
    payload: &[u8],
) -> jni::errors::Result<jbyteArray> {
    encode_result(env, KOTLIN_NATIVE_OK, payload)
}

pub(crate) fn allocate_zeroed(len: usize) -> jni::errors::Result<Zeroizing<Vec<u8>>> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(len)
        .map_err(|_| jni::errors::Error::JniCall(jni::errors::JniError::NoMemory))?;
    buffer.resize(len, 0);
    Ok(Zeroizing::new(buffer))
}

pub(crate) fn error_result<'local>(
    env: &mut Env<'local>,
    status: i32,
) -> jni::errors::Result<jbyteArray> {
    // Never invoke JNI allocation while a JVM exception is pending.
    if env.exception_check() {
        return Err(jni::errors::Error::JavaException);
    }
    encode_result(env, status, &[])
}

pub(crate) fn backend_internal_result<'local>(
    env: &mut Env<'local>,
) -> jni::errors::Result<jbyteArray> {
    clear_pending_exception(env);
    error_result(env, KOTLIN_NATIVE_BACKEND_INTERNAL)
}

fn clear_pending_exception(env: &mut Env<'_>) {
    if env.exception_check() {
        env.exception_clear();
    }
}

pub(crate) fn encode_result<'local>(
    env: &mut Env<'local>,
    status: i32,
    payload: &[u8],
) -> jni::errors::Result<jbyteArray> {
    let capacity = STATUS_LEN
        .checked_add(payload.len())
        .ok_or(jni::errors::Error::JniCall(jni::errors::JniError::Unknown))?;
    // Native result payloads may contain plaintext or derived key material.
    // Drop-time wiping covers JNI allocation errors and unwind paths.
    let mut encoded = Vec::new();
    encoded
        .try_reserve_exact(capacity)
        .map_err(|_| jni::errors::Error::JniCall(jni::errors::JniError::NoMemory))?;
    let mut encoded = Zeroizing::new(encoded);
    encoded.extend_from_slice(&status.to_be_bytes());
    encoded.extend_from_slice(payload);
    let output: JByteArray<'local> = env.byte_array_from_slice(&encoded)?;
    encoded.zeroize();
    Ok(output.into_raw())
}

// A failed JNI allocation can also prevent reporting the original error.
// Only a second failure may cross this boundary as a null array.
pub(crate) fn finish_derivation(
    env: &mut EnvUnowned<'_>,
    result: Outcome<jbyteArray, jni::errors::Error>,
) -> jbyteArray {
    match result {
        Outcome::Ok(value) => value,
        Outcome::Err(_) | Outcome::Panic(_) => {
            match env.with_env(backend_internal_result).into_outcome() {
                Outcome::Ok(value) => value,
                Outcome::Err(_) | Outcome::Panic(_) => std::ptr::null_mut(),
            }
        }
    }
}

#[cfg(test)]
#[path = "kotlin_result_tests.rs"]
mod tests;
