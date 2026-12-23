// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SHA-2-256 hashing and its fixed-length digest wrapper.
#![cfg(feature = "sha2")]

//! SHA-2 facade routes backed by the semantic hash operation owner.

pub use crypto_sha2::{
    Sha2_384Digest, Sha2_512Digest, SHA2_384_DIGEST_LENGTH, SHA2_512_DIGEST_LENGTH,
};
pub use crypto_sha2_256::{Sha2_256Digest, Sha2_256Hasher, SHA2_256_DIGEST_LENGTH};

include!("gen/sha2_facade.rs");
