// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! JWA ECDH-ES Concat KDF over SHA-256 for deriving content-encryption keys
//! from an ECDH shared secret.
#![cfg(feature = "concat-kdf")]

//! JWA Concat KDF facade routes backed by the semantic KDF operation owner.

pub use crypto_concat_kdf::{
    JwaAlgorithmId, JwaConcatKdfOutput, JwaConcatKdfRequest, JwaPartyInfo, JwaSharedSecret,
    JWA_CONCAT_KDF_MAX_INFO_LENGTH, JWA_CONCAT_KDF_MAX_SHARED_SECRET_LENGTH,
    JWA_CONCAT_KDF_SHA256_DIGEST_LENGTH,
};

pub use crate::operations::kdf::derive_jwa_concat_kdf_sha256;
