// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SHA-3-256 hashing and its fixed-length digest wrapper.
#![cfg(feature = "sha3")]

//! SHA-3 facade routes backed by the semantic hash operation owner.

pub use crypto_sha3::{
    Sha3_224Digest, Sha3_384Digest, Sha3_512Digest, SHA3_224_DIGEST_LENGTH, SHA3_384_DIGEST_LENGTH,
    SHA3_512_DIGEST_LENGTH,
};
pub use crypto_sha3_256::{Sha3_256Digest, Sha3_256Hasher, SHA3_256_DIGEST_LENGTH};

pub use crate::operations::hash::{shake128_expand_into, shake256_expand_into};

include!("gen/sha3_facade.rs");
