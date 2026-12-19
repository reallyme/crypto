// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![doc = include_str!("../README.md")]
#![doc = "\nP-256 KEM operations reserve 64 KiB on native targets and 192 KiB on WASM for retired-stack clearing; P-384, P-521 and NIST/ML-KEM hybrids reserve 192 KiB. Caller stacks also need headroom for live frames and backend work."]
#![forbid(unsafe_code)]

#[cfg(feature = "base-p256-aes128gcm")]
pub mod base_p256;
mod constants;
#[cfg(feature = "backend-native")]
#[macro_use]
mod dispatch;
#[cfg(any(feature = "kem-secp256k1", feature = "kem-x448"))]
mod dhkem;
#[cfg(feature = "backend-native")]
mod error;
#[cfg(feature = "backend-native")]
mod export;
mod identifiers;
#[cfg(feature = "backend-native")]
mod keypair;
#[cfg(feature = "kem-ml-kem-1024-p384")]
mod mlkem1024p384;
#[cfg(feature = "kem-ml-kem-512")]
mod mlkem512;
#[cfg(feature = "kem-ml-kem-768-p256")]
mod mlkem768p256;
#[cfg(any(
    feature = "aead-aes128-gcm",
    feature = "aead-aes256-gcm",
    feature = "aead-chacha20-poly1305"
))]
mod open_record;
#[cfg(feature = "proto")]
mod proto;
#[cfg(all(feature = "proto", feature = "test-vectors"))]
pub mod proto_conformance;
#[cfg(all(feature = "proto", feature = "backend-native"))]
pub mod proto_key_material;
/// Protected protocol request adapters and native context borrows.
#[cfg(feature = "proto")]
pub mod proto_protocol;
#[cfg(feature = "backend-native")]
mod random;
#[cfg(feature = "backend-native")]
mod seal;
#[cfg(feature = "kem-secp256k1")]
mod secp256k1;
#[cfg(feature = "backend-native")]
#[path = "gen/kem_stack.rs"]
mod sensitive_stack;
#[cfg(feature = "backend-native")]
mod setup_receiver;
#[cfg(feature = "backend-native")]
mod setup_sender;
mod types;
#[cfg(any(feature = "kem-x25519", feature = "kem-x448"))]
mod validate_dh_public_key;
mod validation;
#[cfg(feature = "kem-x448")]
mod x448;

pub use constants::{
    HPKE_AEAD_AES_128_GCM, HPKE_AEAD_AES_256_GCM, HPKE_AEAD_CHACHA20_POLY1305,
    HPKE_AEAD_EXPORT_ONLY, HPKE_AEAD_NONCE_LEN, HPKE_AEAD_TAG_LEN, HPKE_ENCAPSULATED_KEY_MAX_LEN,
    HPKE_KDF_HKDF_SHA256, HPKE_KDF_HKDF_SHA384, HPKE_KDF_HKDF_SHA512, HPKE_KDF_SHAKE128,
    HPKE_KDF_SHAKE256, HPKE_KDF_TURBO_SHAKE128, HPKE_KDF_TURBO_SHAKE256,
    HPKE_KEM_DHKEM_CP256_HKDF_SHA256, HPKE_KEM_DHKEM_CP384_HKDF_SHA384,
    HPKE_KEM_DHKEM_CP521_HKDF_SHA512, HPKE_KEM_DHKEM_P256_HKDF_SHA256,
    HPKE_KEM_DHKEM_P384_HKDF_SHA384, HPKE_KEM_DHKEM_P521_HKDF_SHA512,
    HPKE_KEM_DHKEM_SECP256K1_HKDF_SHA256, HPKE_KEM_DHKEM_X25519_ELLIGATOR_HKDF_SHA256,
    HPKE_KEM_DHKEM_X25519_HKDF_SHA256, HPKE_KEM_DHKEM_X448_HKDF_SHA512, HPKE_KEM_ML_KEM_1024,
    HPKE_KEM_ML_KEM_1024_P384, HPKE_KEM_ML_KEM_512, HPKE_KEM_ML_KEM_768, HPKE_KEM_ML_KEM_768_P256,
    HPKE_KEM_X25519_KYBER768_DRAFT00, HPKE_KEM_X_WING, HPKE_MIN_PSK_LEN, HPKE_P256_PRIVATE_KEY_LEN,
    HPKE_P256_PUBLIC_KEY_LEN, HPKE_P384_PRIVATE_KEY_LEN, HPKE_P384_PUBLIC_KEY_LEN,
    HPKE_P521_PRIVATE_KEY_LEN, HPKE_P521_PUBLIC_KEY_LEN, HPKE_PRIVATE_KEY_MAX_LEN,
    HPKE_PUBLIC_KEY_MAX_LEN, HPKE_SECP256K1_PRIVATE_KEY_LEN, HPKE_SECP256K1_PUBLIC_KEY_LEN,
    HPKE_X25519_PRIVATE_KEY_LEN, HPKE_X25519_PUBLIC_KEY_LEN, HPKE_X448_PRIVATE_KEY_LEN,
    HPKE_X448_PUBLIC_KEY_LEN,
};
pub use crypto_core::CryptoError;
#[cfg(all(feature = "backend-native", feature = "test-vectors"))]
pub use export::sender_export_derand;
#[cfg(feature = "backend-native")]
pub use export::{receiver_export, sender_export};
pub use identifiers::{
    HpkeAeadId, HpkeComponentSupport, HpkeKdfId, HpkeKemId, HpkeSuite,
    MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519, HPKE_DHKEM_P256_HKDF_SHA256_AES128GCM,
    HPKE_DHKEM_P256_HKDF_SHA256_AES256GCM, HPKE_DHKEM_P384_HKDF_SHA384_AES256GCM,
    HPKE_DHKEM_P521_HKDF_SHA512_AES256GCM, HPKE_DHKEM_X25519_HKDF_SHA256_AES128GCM,
    HPKE_DHKEM_X25519_HKDF_SHA256_CHACHA20POLY1305, HPKE_MLKEM1024P384_HKDF_SHA384_AES256GCM,
    HPKE_MLKEM1024P384_SHAKE256_AES256GCM, HPKE_MLKEM1024_HKDF_SHA384_AES256GCM,
    HPKE_MLKEM1024_SHAKE256_AES256GCM, HPKE_MLKEM512_HKDF_SHA256_AES128GCM,
    HPKE_MLKEM768P256_SHAKE256_AES256GCM, HPKE_MLKEM768_HKDF_SHA384_AES256GCM,
    HPKE_MLKEM768_SHAKE256_AES256GCM, HPKE_REGISTERED_AEADS, HPKE_REGISTERED_KDFS,
    HPKE_REGISTERED_KEMS, HPKE_XWING_HKDF_SHA256_CHACHA20POLY1305,
    HPKE_XWING_HKDF_SHA384_AES256GCM, MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384,
    MLS_192_MLKEM1024_AES256GCM_SHA384_P384, MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
    MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
};
#[cfg(feature = "backend-native")]
pub use keypair::{derive_keypair, derive_keypair_from_ikm, keygen};
#[cfg(all(feature = "backend-native", feature = "test-vectors"))]
pub use seal::seal_base_derand;
#[cfg(feature = "backend-native")]
pub use seal::{open_base, open_psk, seal_base, seal_psk};
#[cfg(feature = "backend-native")]
pub use setup_receiver::{setup_receiver_psk, HpkePskReceiverSetupRequest, HpkeReceiverContext};
#[cfg(feature = "backend-native")]
pub use setup_sender::{
    setup_sender_psk, HpkePskSenderSetupOutput, HpkePskSenderSetupRequest, HpkeSenderContext,
};
#[cfg(all(feature = "backend-native", feature = "test-vectors"))]
pub use setup_sender::{setup_sender_psk_derand, HpkeDerandPskSenderSetupRequest};
#[cfg(feature = "test-vectors")]
pub use types::{HpkeDerandSealRequest, HpkeDerandSenderExportRequest};
pub use types::{
    HpkeExporterSecret, HpkeKeyPair, HpkeOpenOutput, HpkeOpenRequest, HpkePrivateKeyBytes,
    HpkePskIdRef, HpkePskOpenRequest, HpkePskRef, HpkePskSealRequest, HpkeReceiverExportRequest,
    HpkeSealOutput, HpkeSealRequest, HpkeSenderExportOutput, HpkeSenderExportRequest,
};
