// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! HKDF (RFC 5869) extract-and-expand key derivation over the SHA-2/SHA-3 suites,
//! with domain-separated key derivation helpers.
#![cfg(feature = "hkdf")]

//! HKDF facade routes backed by the semantic KDF operation owner.

pub use crypto_hkdf::{
    DeriveRequest, DomainKeyPurpose, DomainTag, HkdfInfo, HkdfInputKeyMaterial, HkdfOutput,
    HkdfSalt, HkdfSha384Prk, HkdfSuite, HKDF_SHA384_MAX_OUTPUT_LENGTH, HKDF_SHA384_PRK_LENGTH,
};

pub use crate::operations::kdf::derive_domain_hkdf_key_32;
pub use crate::operations::kdf::derive_hkdf;
pub use crate::operations::kdf::expand_hkdf_sha384;
pub use crate::operations::kdf::extract_hkdf_sha384;
