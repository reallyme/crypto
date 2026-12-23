// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Primary generated protobuf operation-response boundary.
#![cfg(feature = "operation-response")]

//! Primary facade structured operation boundary.
//!
//! Wire-format decoding and encoding stay in `crates/proto`. This module owns
//! the generated operation request/response execution boundary and routes every
//! declared branch either through the semantic operation layer or to a typed
//! unsupported-provider outcome.

mod algorithms;
mod boundary;
mod error;
#[cfg(all(feature = "hpke-api", any(feature = "native", feature = "wasm")))]
mod hpke;
mod identifier;
mod kdf;
mod kem_algorithms;
mod key_agreement_algorithms;
mod operation_error;
mod operations;
mod request;
mod request_hpke;
mod request_kdf;
mod request_signature;
mod request_symmetric;
mod response;
#[cfg(all(feature = "sha3", any(feature = "native", feature = "wasm")))]
mod shake;
mod signature;
mod signature_algorithms;
mod wire_error;

pub use self::boundary::{
    process_operation_response, process_operation_response_json,
    process_operation_response_json_output, process_operation_response_output,
};
pub use crypto_proto::operation_response_wire::MAX_CRYPTO_OPERATION_RESPONSE_BYTES;
pub use crypto_proto::wire::{MAX_CRYPTO_PROTO_JSON_BYTES, MAX_CRYPTO_PROTO_MESSAGE_BYTES};

/// Protobuf-defined caller-owned incremental hashing lifecycle.
#[cfg(any(feature = "sha2", feature = "sha3"))]
pub mod incremental_hash;
