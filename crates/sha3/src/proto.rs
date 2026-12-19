// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Standalone SHAKE256 expansion with exact caller-selected output length.
//!
//! The native XOF accepts zero and arbitrary output widths. This adapter does
//! not allocate output, select a provider or register an executable root route.
//! The caller supplies storage under its own resource and cleanup policy. A
//! generated `CryptoShake256ExpandResult.output` is a clearing destination once
//! the caller has initialized its permitted length; `Zeroizing` storage is also
//! supported. Input bytes pass through exactly.

use crypto_proto::error_types::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::CryptoShake256ExpandRequest;

include!("gen/shake256_proto.rs");
