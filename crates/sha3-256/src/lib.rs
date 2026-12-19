// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SHA3-256 (FIPS 202) digest wrapper.

#[path = "gen/digest.rs"]
mod digest;

pub use digest::{digest, Sha3_256Digest, SHA3_256_DIGEST_LENGTH};

mod incremental;

/// Canonical schema-defined failure for incremental hash operations.
pub use crypto_proto::error_types::CryptoError;
pub use incremental::Sha3_256Hasher;
