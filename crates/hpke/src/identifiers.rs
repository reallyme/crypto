// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::constants::HPKE_AEAD_TAG_LEN;

#[path = "generated/hpke_contract_constants.rs"]
mod contract_constants;

include!("gen/support.rs");

pub use contract_constants::HpkeKemId;

impl HpkeKemId {
    /// Reports whether this registered KEM has a reviewed implementation.
    pub const fn support(self) -> HpkeComponentSupport {
        match self {
            Self::DhKemP256HkdfSha256 if cfg!(feature = "kem-dh-p256") => {
                HpkeComponentSupport::Executable
            }
            Self::DhKemP384HkdfSha384 if cfg!(feature = "kem-dh-p384") => {
                HpkeComponentSupport::Executable
            }
            Self::DhKemP521HkdfSha512 if cfg!(feature = "kem-dh-p521") => {
                HpkeComponentSupport::Executable
            }
            Self::DhKemSecp256k1HkdfSha256 if cfg!(feature = "kem-secp256k1") => {
                HpkeComponentSupport::Executable
            }
            Self::DhKemX25519HkdfSha256 if cfg!(feature = "kem-x25519") => {
                HpkeComponentSupport::Executable
            }
            Self::DhKemX448HkdfSha512 if cfg!(feature = "kem-x448") => {
                HpkeComponentSupport::Executable
            }
            Self::MlKem512 if cfg!(feature = "kem-ml-kem-512") => HpkeComponentSupport::Executable,
            Self::MlKem768 if cfg!(feature = "kem-ml-kem-768") => HpkeComponentSupport::Executable,
            Self::MlKem1024 if cfg!(feature = "kem-ml-kem-1024") => {
                HpkeComponentSupport::Executable
            }
            Self::MlKem768P256 if cfg!(feature = "kem-ml-kem-768-p256") => {
                HpkeComponentSupport::Executable
            }
            Self::MlKem1024P384 if cfg!(feature = "kem-ml-kem-1024-p384") => {
                HpkeComponentSupport::Executable
            }
            Self::XWing if cfg!(feature = "kem-x-wing") => HpkeComponentSupport::Executable,
            Self::DhKemCp256HkdfSha256
            | Self::DhKemCp384HkdfSha384
            | Self::DhKemCp521HkdfSha512
            | Self::DhKemX25519ElligatorHkdfSha256
            | Self::X25519Kyber768Draft00
            | Self::DhKemP256HkdfSha256
            | Self::DhKemP384HkdfSha384
            | Self::DhKemP521HkdfSha512
            | Self::DhKemSecp256k1HkdfSha256
            | Self::DhKemX25519HkdfSha256
            | Self::DhKemX448HkdfSha512
            | Self::MlKem512
            | Self::MlKem768
            | Self::MlKem1024
            | Self::MlKem768P256
            | Self::MlKem1024P384
            | Self::XWing => HpkeComponentSupport::RegisteredUnavailable,
        }
    }
}

pub use contract_constants::HpkeKdfId;

impl HpkeKdfId {
    /// Reports whether this registered KDF has a reviewed implementation.
    pub const fn support(self) -> HpkeComponentSupport {
        match self {
            Self::HkdfSha256 if cfg!(feature = "kdf-hkdf-sha256") => {
                HpkeComponentSupport::Executable
            }
            Self::HkdfSha384 if cfg!(feature = "kdf-hkdf-sha384") => {
                HpkeComponentSupport::Executable
            }
            Self::HkdfSha512 if cfg!(feature = "kdf-hkdf-sha512") => {
                HpkeComponentSupport::Executable
            }
            Self::Shake256 if cfg!(feature = "kdf-shake256") => HpkeComponentSupport::Executable,
            Self::HkdfSha256
            | Self::HkdfSha384
            | Self::HkdfSha512
            | Self::Shake128
            | Self::Shake256
            | Self::TurboShake128
            | Self::TurboShake256 => HpkeComponentSupport::RegisteredUnavailable,
        }
    }
}

pub use contract_constants::HpkeAeadId;

impl HpkeAeadId {
    /// Reports whether this registered AEAD has a reviewed implementation.
    pub const fn support(self) -> HpkeComponentSupport {
        match self {
            Self::Aes128Gcm if cfg!(feature = "aead-aes128-gcm") => {
                HpkeComponentSupport::Executable
            }
            Self::Aes256Gcm if cfg!(feature = "aead-aes256-gcm") => {
                HpkeComponentSupport::Executable
            }
            Self::ChaCha20Poly1305 if cfg!(feature = "aead-chacha20-poly1305") => {
                HpkeComponentSupport::Executable
            }
            Self::ExportOnly if cfg!(feature = "aead-export-only") => {
                HpkeComponentSupport::Executable
            }
            Self::Aes128Gcm | Self::Aes256Gcm | Self::ChaCha20Poly1305 | Self::ExportOnly => {
                HpkeComponentSupport::RegisteredUnavailable
            }
        }
    }
}

/// Complete IANA HPKE KEM registry snapshot supported by the `0.3.17` contract.
pub use contract_constants::HPKE_REGISTERED_KEMS;

/// Complete IANA HPKE KDF registry snapshot supported by the `0.3.17` contract.
pub use contract_constants::HPKE_REGISTERED_KDFS;

/// Complete IANA HPKE AEAD registry snapshot supported by the `0.3.17` contract.
pub use contract_constants::HPKE_REGISTERED_AEADS;

include!("gen/suite.rs");

impl HpkeSuite {
    /// AEAD tag length, or zero for export-only mode.
    pub const fn tag_len(self) -> usize {
        match self.aead {
            HpkeAeadId::ExportOnly => 0,
            HpkeAeadId::Aes128Gcm | HpkeAeadId::Aes256Gcm | HpkeAeadId::ChaCha20Poly1305 => {
                HPKE_AEAD_TAG_LEN
            }
        }
    }
}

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
