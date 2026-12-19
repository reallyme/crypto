// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Signed 32-bit status code returned by C ABI entry points
/// (`rm_crypto_status_t` in the C header).
///
/// Functions return `0` on success and negative values for ABI or primitive
/// failures. Executable protobuf entry points return operation failures only
/// inside their binary result envelope; they never introduce a positive
/// parallel status channel.
pub type CryptoStatus = i32;

/// AEAD tag verification (decryption authentication) failed (`-6`).
pub use crypto_core::contract_constants::ffi_status::CRYPTO_AUTHENTICATION_FAILED;
/// The caller-provided output buffer was too small for the result (`-5`).
pub use crypto_core::contract_constants::ffi_status::CRYPTO_BUFFER_TOO_SMALL;
/// An unexpected internal failure, including a caught panic (`-128`).
pub use crypto_core::contract_constants::ffi_status::CRYPTO_INTERNAL_ERROR;
/// A pointer/length argument was invalid, null where required, or malformed (`-1`).
pub use crypto_core::contract_constants::ffi_status::CRYPTO_INVALID_ARGUMENT;
/// The ciphertext was malformed or had an invalid length (`-4`).
pub use crypto_core::contract_constants::ffi_status::CRYPTO_INVALID_CIPHERTEXT;
/// A supplied key had the wrong length or otherwise failed validation (`-2`).
pub use crypto_core::contract_constants::ffi_status::CRYPTO_INVALID_KEY;
/// The signature was structurally invalid or did not verify (`-3`).
pub use crypto_core::contract_constants::ffi_status::CRYPTO_INVALID_SIGNATURE;
/// Operation succeeded (`0`).
pub use crypto_core::contract_constants::ffi_status::CRYPTO_OK;
