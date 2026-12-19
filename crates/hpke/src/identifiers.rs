// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::constants::HPKE_AEAD_TAG_LEN;

#[path = "generated/hpke_contract_constants.rs"]
mod contract_constants;

include!("gen/support.rs");

pub use contract_constants::HpkeKemId;

pub use contract_constants::HpkeAeadId;
pub use contract_constants::HpkeKdfId;

include!("gen/availability.rs");

/// Complete IANA HPKE KEM registry snapshot supported by the `0.3.17` contract.
pub use contract_constants::HPKE_REGISTERED_KEMS;

/// Complete IANA HPKE KDF registry snapshot supported by the `0.3.17` contract.
pub use contract_constants::HPKE_REGISTERED_KDFS;

/// Complete IANA HPKE AEAD registry snapshot supported by the `0.3.17` contract.
pub use contract_constants::HPKE_REGISTERED_AEADS;

include!("gen/suite.rs");

/// MLS 128-bit profile: X-Wing, HKDF-SHA384, AES-256-GCM, and Ed25519 signatures.
///
/// X-Wing is the ML-KEM-768 + X25519 hybrid KEM standardized by the HPKE PQ
/// draft. The Ed25519 suffix identifies the MLS signature algorithm and does
/// not alter the HPKE ciphersuite triple represented by this value.
// Preserve the exact ciphersuite name used by the MLS draft.
pub use contract_constants::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519;
/// DHKEM(P-256), HKDF-SHA256, AES-128-GCM.
pub use contract_constants::HPKE_DHKEM_P256_HKDF_SHA256_AES128GCM;
/// DHKEM(P-256), HKDF-SHA256, AES-256-GCM.
pub use contract_constants::HPKE_DHKEM_P256_HKDF_SHA256_AES256GCM;
/// DHKEM(P-384), HKDF-SHA384, AES-256-GCM.
pub use contract_constants::HPKE_DHKEM_P384_HKDF_SHA384_AES256GCM;
/// DHKEM(P-521), HKDF-SHA512, AES-256-GCM.
pub use contract_constants::HPKE_DHKEM_P521_HKDF_SHA512_AES256GCM;
/// DHKEM(X25519), HKDF-SHA256, AES-128-GCM.
pub use contract_constants::HPKE_DHKEM_X25519_HKDF_SHA256_AES128GCM;
/// DHKEM(X25519), HKDF-SHA256, ChaCha20-Poly1305.
pub use contract_constants::HPKE_DHKEM_X25519_HKDF_SHA256_CHACHA20POLY1305;
/// MLKEM1024-P384, HKDF-SHA384, AES-256-GCM.
pub use contract_constants::HPKE_MLKEM1024P384_HKDF_SHA384_AES256GCM;
/// MLKEM1024-P384, SHAKE256, AES-256-GCM.
pub use contract_constants::HPKE_MLKEM1024P384_SHAKE256_AES256GCM;
/// ML-KEM-1024, HKDF-SHA384, AES-256-GCM.
pub use contract_constants::HPKE_MLKEM1024_HKDF_SHA384_AES256GCM;
/// ML-KEM-1024, SHAKE256, AES-256-GCM.
pub use contract_constants::HPKE_MLKEM1024_SHAKE256_AES256GCM;
/// ML-KEM-512, HKDF-SHA256, AES-128-GCM.
///
/// ML-KEM-512 targets NIST security category 1. Prefer ML-KEM-768,
/// ML-KEM-1024, or a hybrid KEM unless a constrained profile requires it.
pub use contract_constants::HPKE_MLKEM512_HKDF_SHA256_AES128GCM;
/// MLKEM768-P256, SHAKE256, AES-256-GCM.
pub use contract_constants::HPKE_MLKEM768P256_SHAKE256_AES256GCM;
/// ML-KEM-768, HKDF-SHA384, AES-256-GCM.
pub use contract_constants::HPKE_MLKEM768_HKDF_SHA384_AES256GCM;
/// ML-KEM-768, SHAKE256, AES-256-GCM.
pub use contract_constants::HPKE_MLKEM768_SHAKE256_AES256GCM;
/// X-Wing, HKDF-SHA256, ChaCha20-Poly1305.
pub use contract_constants::HPKE_XWING_HKDF_SHA256_CHACHA20POLY1305;
/// X-Wing (ML-KEM-768 + X25519), HKDF-SHA384, AES-256-GCM.
pub use contract_constants::HPKE_XWING_HKDF_SHA384_AES256GCM;
/// MLS 192-bit profile: MLKEM1024-P384, HKDF-SHA384, AES-256-GCM, and P-384 signatures.
///
/// The profile's MLS transcript hash and HPKE KDF both use SHA-384, but they
/// remain distinct protocol components. The final P-384 suffix identifies the
/// MLS signature algorithm rather than an additional HPKE component.
pub use contract_constants::MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384;
/// MLS 192-bit profile: ML-KEM-1024, HKDF-SHA384, AES-256-GCM, and P-384 signatures.
///
/// The profile's MLS transcript hash and HPKE KDF both use SHA-384, but they
/// remain distinct protocol components. The P-384 suffix identifies the MLS
/// signature algorithm and does not alter the HPKE ciphersuite triple.
pub use contract_constants::MLS_192_MLKEM1024_AES256GCM_SHA384_P384;
/// MLS 192-bit profile: ML-KEM-768, HKDF-SHA384, AES-256-GCM, and ML-DSA-65 signatures.
///
/// The ML-DSA-65 suffix identifies the MLS signature algorithm and does not
/// alter the HPKE ciphersuite triple represented by this value.
pub use contract_constants::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65;
/// MLS 256-bit profile: ML-KEM-1024, HKDF-SHA384, AES-256-GCM, and ML-DSA-87 signatures.
///
/// The ML-DSA-87 suffix identifies the MLS signature algorithm and does not
/// alter the HPKE ciphersuite triple represented by this value.
pub use contract_constants::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87;
