// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SHA-3 facade routes backed by the semantic hash operation owner.

pub use crypto_sha3::{
    Sha3_224Digest, Sha3_384Digest, Sha3_512Digest, SHA3_224_DIGEST_LENGTH, SHA3_384_DIGEST_LENGTH,
    SHA3_512_DIGEST_LENGTH,
};
pub use crypto_sha3_256::{Sha3_256Digest, Sha3_256Hasher, SHA3_256_DIGEST_LENGTH};

/// Expands the input with SHAKE128 into caller-owned storage.
pub fn shake128_expand_into(input: &[u8], output: &mut [u8]) {
    crate::operations::hash::shake128_expand_into(input, output);
}

/// Expands the input with SHAKE256 into caller-owned storage.
pub fn shake256_expand_into(input: &[u8], output: &mut [u8]) {
    crate::operations::hash::shake256_expand_into(input, output);
}

/// Compute a SHA3-224 digest through the operation layer.
#[must_use]
pub fn digest_sha3_224(message: &[u8]) -> Sha3_224Digest {
    crate::operations::hash::sha3_224(message)
}

/// Compute a SHA3-256 digest through the operation layer.
#[must_use]
pub fn digest(message: &[u8]) -> Sha3_256Digest {
    crate::operations::hash::sha3_256(message)
}

/// Compute a SHA3-384 digest through the operation layer.
#[must_use]
pub fn digest_sha3_384(message: &[u8]) -> Sha3_384Digest {
    crate::operations::hash::sha3_384(message)
}

/// Compute a SHA3-512 digest through the operation layer.
#[must_use]
pub fn digest_sha3_512(message: &[u8]) -> Sha3_512Digest {
    crate::operations::hash::sha3_512(message)
}
