// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! HKDF facade routes backed by the semantic KDF operation owner.

pub use crypto_hkdf::{
    DeriveRequest, DomainKeyPurpose, DomainTag, HkdfInfo, HkdfInputKeyMaterial, HkdfOutput,
    HkdfSalt, HkdfSha384Prk, HkdfSuite, HKDF_SHA384_MAX_OUTPUT_LENGTH, HKDF_SHA384_PRK_LENGTH,
};

pub use crate::operations::kdf::derive_domain_hkdf_key_32 as derive_domain_key_32;
pub use crate::operations::kdf::derive_hkdf as derive;
pub use crate::operations::kdf::expand_hkdf_sha384 as expand_sha384;
pub use crate::operations::kdf::extract_hkdf_sha384 as extract_sha384;
