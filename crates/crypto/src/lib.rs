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

#[cfg(any(
    feature = "prime-groups",
    all(
        feature = "brainpool",
        not(all(feature = "brainpool-openssl", not(target_arch = "wasm32")))
    )
))]
mod brainpool_parameters;
#[cfg(feature = "ecdsa-explicit")]
pub mod ecdsa_explicit;
#[cfg(feature = "ed448")]
pub mod ed448;
#[cfg(feature = "key-identifier-sha1")]
pub mod key_identifier;
#[cfg(any(feature = "ecdsa-explicit", feature = "ed448"))]
pub mod key_random;
#[cfg(any(feature = "ecdsa-explicit", feature = "ed448"))]
mod key_storage;
#[cfg(all(
    any(feature = "brainpool-openssl", feature = "ed448-openssl"),
    not(target_arch = "wasm32")
))]
mod native_provider;
#[cfg(feature = "prime-groups")]
pub mod prime_groups;

#[cfg(all(feature = "wasm", not(target_arch = "wasm32"), not(feature = "native")))]
compile_error!(
    "reallyme-crypto's `wasm` backend lane must be checked with \
     `--target wasm32-unknown-unknown`. Host builds should use the `native` \
     backend lane, or include `native` when running all-feature host checks."
);

#[cfg(feature = "operation-response")]
mod native_contract_support;

/// Shared schema types. Provider callbacks and stack management stay internal
/// to the primitive crates.
///
/// ```compile_fail
/// use reallyme_crypto::core::with_sensitive_stack;
/// ```
pub mod core {
    #[cfg(feature = "operation-response")]
    pub use crypto_core::convert;
    pub use crypto_core::{
        algorithm, contract_constants, error, random, AeadAlgorithm, Algorithm, CryptoError,
        CryptoErrorBranch, CryptoErrorReason, HashAlgorithm, KeyWrapAlgorithm, MacAlgorithm,
        RngOutputKind, SlhDsaSizes,
    };
}
pub use crypto_core::{
    AeadAlgorithm, Algorithm, CryptoError, HashAlgorithm, KeyWrapAlgorithm, MacAlgorithm,
};

/// Operation-layer domain conventions shared by Rust and adapter boundaries.
pub mod operations;

/// Typed ownership, retention, export, and destruction contracts for secrets.
pub mod secret_material;

/// JSON Web Key envelope types and public-key conversion helpers.
#[cfg(feature = "jwk")]
pub mod jwk {
    pub use envelopes_jwk::{
        ed25519, error, jwk, mldsa87, mlkem1024, p256, pq, secp256k1, x25519, AkpJwk, EcJwk, Jwk,
        JwkOptions, Jwks, JwtError, OkpJwk,
    };
    #[cfg(feature = "operation-response")]
    pub use envelopes_jwk::{proto_options, proto_transforms};
    include!("gen/jwk_exports.rs");
}

/// Bidirectional conversion between JWK and Multikey public-key envelopes.
#[cfg(feature = "jwk-multikey")]
pub mod jwk_multikey {
    #[cfg(feature = "operation-response")]
    pub use envelopes_jwk_multikey::proto_transforms;
    pub use envelopes_jwk_multikey::{jwk_to_multikey, multikey_to_jwk, JwkMultikeyError};
}

/// Algorithm-selected dispatch: keygen, sign/verify, key agreement, KEM, AEAD,
/// hashing, and multikey binding routed by an [`core::Algorithm`] selector.
#[cfg(feature = "dispatch")]
pub mod dispatch;

/// Deterministic conformance adapters under the existing test-vectors feature.
#[cfg(all(feature = "operation-response", feature = "test-vectors"))]
pub mod conformance_contract;

/// Standalone adapters for existing signature and public-key format helpers.
#[cfg(feature = "operation-response")]
pub mod format_contract;

/// Standalone generation contract for existing key-agreement operations.
#[cfg(feature = "operation-response")]
pub mod key_agreement_contract;

/// Primary generated protobuf operation-response boundary.
#[cfg(feature = "operation-response")]
pub mod operation_contract;

/// Signer/verifier traits and dispatch-backed implementations for producing and
/// checking detached signatures.
#[cfg(feature = "signer")]
pub mod signer;

/// AES-GCM authenticated encryption primitives and their typed key/nonce
/// wrappers and length constants.
#[cfg(feature = "aes")]
pub mod aes;

/// AES-128, AES-192, and AES-256 Key Wrap (RFC 3394) for compact key material.
#[cfg(feature = "aes-kw")]
pub mod aes_kw;

/// AES-256-GCM-SIV nonce-misuse-resistant authenticated encryption primitive and
/// its typed key/nonce wrappers and length constants.
#[cfg(feature = "aes-gcm-siv")]
pub mod aes_gcm_siv;

/// ChaCha20-Poly1305 and XChaCha20-Poly1305 authenticated encryption
/// primitives with typed key and nonce wrappers.
#[cfg(feature = "chacha20-poly1305")]
pub mod chacha20_poly1305;

/// Argon2id password-based key derivation, including platform-tuned cost
/// profiles and typed salt/secret/derived-key wrappers.
#[cfg(feature = "argon2id")]
pub mod argon2id;

/// OS-backed cryptographically secure randomness and typed generators for AEAD
/// nonces and Argon2 salts.
#[cfg(feature = "csprng")]
pub mod csprng;

/// Ed25519 signatures: keypair generation, sign/verify, and public-key encoding.
#[cfg(feature = "ed25519")]
pub mod ed25519;

/// HMAC authentication tags over SHA-256, SHA-384, and SHA-512.
#[cfg(feature = "hmac")]
pub mod hmac;

/// JWA ECDH-ES Concat KDF over SHA-256 for deriving content-encryption keys
/// from an ECDH shared secret.
#[cfg(feature = "concat-kdf")]
pub mod concat_kdf;

/// NIST P-256 (secp256r1) ECDSA message and SHA-256 digest helpers, with
/// public-key compression and Secure Enclave handle encoding.
#[cfg(feature = "p256")]
pub mod p256;

/// NIST P-384 (secp384r1) ECDSA and ECDH, with public-key
/// compression/decompression helpers.
#[cfg(feature = "p384")]
pub mod p384;

/// NIST P-521 (secp521r1) ECDSA and ECDH, with public-key
/// compression/decompression helpers.
#[cfg(feature = "p521")]
pub mod p521;

/// PBKDF2 password-based key derivation conforming to RFC 8018.
#[cfg(feature = "pbkdf2")]
pub mod pbkdf2;

/// RSA signature verification for PKCS#1 v1.5 and PSS.
#[cfg(feature = "rsa")]
pub mod rsa;

/// secp256k1 ECDSA signs SHA-256(message) once, returns compact low-S `r || s`,
/// and uses compressed SEC1 public keys as the canonical API representation.
#[cfg(feature = "secp256k1")]
pub mod secp256k1;

/// X25519 Diffie–Hellman key agreement and public-key encoding.
#[cfg(feature = "x25519")]
pub mod x25519;

/// X-Wing hybrid KEM over X25519 plus ML-KEM-768.
#[cfg(feature = "x-wing")]
pub mod x_wing;

/// RFC 9180 HPKE Base-mode encryption over supported DHKEM/HKDF/AEAD suites.
#[cfg(feature = "hpke-api")]
pub mod hpke;

/// HKDF (RFC 5869) extract-and-expand key derivation over the SHA-2/SHA-3 suites,
/// with domain-separated key derivation helpers.
#[cfg(feature = "hkdf")]
pub mod hkdf;

/// KMAC256 key derivation for protocols using NIST SP 800-108 and SP 800-185.
#[cfg(feature = "kmac")]
pub mod kmac;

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

/// SLH-DSA-SHA2-128s (FIPS 205) hash-based post-quantum signatures.
#[cfg(feature = "slh-dsa")]
pub mod slh_dsa;

/// ML-KEM-512 (FIPS 203) post-quantum key encapsulation: keygen, encapsulate,
/// and decapsulate.
#[cfg(feature = "ml-kem-512")]
#[path = "gen/ml_kem_512.rs"]
pub mod ml_kem_512;

/// ML-KEM-768 (FIPS 203) post-quantum key encapsulation: keygen, encapsulate,
/// and decapsulate.
#[cfg(feature = "ml-kem-768")]
#[path = "gen/ml_kem_768.rs"]
pub mod ml_kem_768;

/// ML-KEM-1024 (FIPS 203) post-quantum key encapsulation: keygen, encapsulate,
/// and decapsulate.
#[cfg(feature = "ml-kem-1024")]
#[path = "gen/ml_kem_1024.rs"]
pub mod ml_kem_1024;

/// SHA-2-256 hashing and its fixed-length digest wrapper.
#[cfg(feature = "sha2")]
pub mod sha2;

/// SHA-3-256 hashing and its fixed-length digest wrapper.
#[cfg(feature = "sha3")]
pub mod sha3;

/// BN254 Poseidon2 byte hashing compatible with ReallyMe ZK circuits.
#[cfg(feature = "poseidon2")]
pub mod poseidon2;

/// Protected standalone retained-record compatibility operation.
#[cfg(feature = "operation-response")]
pub mod legacy_aead_contract;

/// Protected standalone PKI ECDSA digest verification operation.
#[cfg(feature = "operation-response")]
pub mod ecdsa_digest_contract;
