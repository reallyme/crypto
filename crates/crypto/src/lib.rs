// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ReallyMe cryptographic primitives, dispatch and signing.
//!
//! Cargo features and the target select the native or WebAssembly backend.
//! Swift and Kotlin select providers in their SDKs. Providers fail closed
//! without fallback. The protobuf contract defines operations and typed
//! errors. Conformance vectors test parity across provider routes.
//!
//! This crate forbids unsafe code. Secret owners zeroize on drop.
//! See SECURITY.md for the security model and the examples below for usage.

#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod brainpool_parameters;
pub mod ecdsa_explicit;
pub mod ed448;
pub mod key_identifier;
pub mod key_random;
mod key_storage;
mod native_provider;
pub mod prime_groups;

#[cfg(all(feature = "wasm", not(target_arch = "wasm32"), not(feature = "native")))]
compile_error!(
    "reallyme-crypto's `wasm` backend lane must be checked with \
     `--target wasm32-unknown-unknown`. Host builds should use the `native` \
     backend lane, or include `native` when running all-feature host checks."
);
pub mod core;
mod native_contract_support;
pub use crypto_core::{
    AeadAlgorithm, Algorithm, CryptoError, HashAlgorithm, KeyWrapAlgorithm, MacAlgorithm,
};
pub mod aes;
pub mod aes_gcm_siv;
pub mod aes_kw;
pub mod argon2id;
pub mod chacha20_poly1305;
pub mod concat_kdf;
pub mod conformance_contract;
pub mod csprng;
pub mod dispatch;
pub mod ecdsa_digest_contract;
pub mod ed25519;
pub mod format_contract;
pub mod hkdf;
pub mod hmac;
pub mod hpke;
pub mod jwk;
pub mod jwk_multikey;
pub mod key_agreement_contract;
pub mod kmac;
pub mod legacy_aead_contract;
/// ML-DSA-44 (FIPS 204) key generation, signatures and public-key encoding.
#[cfg(feature = "ml-dsa-44")]
#[path = "gen/ml_dsa_44.rs"]
pub mod ml_dsa_44;
/// ML-DSA-65 (FIPS 204) key generation, signatures and public-key encoding.
#[cfg(feature = "ml-dsa-65")]
#[path = "gen/ml_dsa_65.rs"]
pub mod ml_dsa_65;
/// ML-DSA-87 (FIPS 204) key generation, signatures and public-key encoding.
#[cfg(feature = "ml-dsa-87")]
#[path = "gen/ml_dsa_87.rs"]
pub mod ml_dsa_87;
/// ML-KEM-1024 (FIPS 203) key generation, encapsulation and decapsulation.
#[cfg(feature = "ml-kem-1024")]
#[path = "gen/ml_kem_1024.rs"]
pub mod ml_kem_1024;
/// ML-KEM-512 (FIPS 203) key generation, encapsulation and decapsulation.
#[cfg(feature = "ml-kem-512")]
#[path = "gen/ml_kem_512.rs"]
pub mod ml_kem_512;
/// ML-KEM-768 (FIPS 203) key generation, encapsulation and decapsulation.
#[cfg(feature = "ml-kem-768")]
#[path = "gen/ml_kem_768.rs"]
pub mod ml_kem_768;
pub mod operation_contract;
pub mod operations;
pub mod p256;
pub mod p384;
pub mod p521;
pub mod pbkdf2;
pub mod poseidon2;
pub mod rsa;
pub mod secp256k1;
pub mod secret_material;
pub mod sha2;
pub mod sha3;
pub mod signer;
pub mod slh_dsa;
pub mod x25519;
pub mod x_wing;
