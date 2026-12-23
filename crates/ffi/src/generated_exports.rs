// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// C ABI surface for ML-DSA-44 (post-quantum) signing and verification.
#[allow(unsafe_code)]
#[path = "gen/ml_dsa_44.rs"]
pub mod ml_dsa_44;
/// C ABI surface for ML-DSA-65 (post-quantum) signing and verification.
#[allow(unsafe_code)]
#[path = "gen/ml_dsa_65.rs"]
pub mod ml_dsa_65;
/// C ABI surface for ML-DSA-87 (post-quantum) signing and verification.
#[allow(unsafe_code)]
#[path = "gen/ml_dsa_87.rs"]
pub mod ml_dsa_87;
/// C ABI surface for ML-KEM-1024 (post-quantum) key encapsulation.
#[allow(unsafe_code)]
#[path = "gen/ml_kem_1024.rs"]
pub mod ml_kem_1024;
/// C ABI surface for ML-KEM-512 (post-quantum) key encapsulation.
#[allow(unsafe_code)]
#[path = "gen/ml_kem_512.rs"]
pub mod ml_kem_512;
/// C ABI surface for ML-KEM-768 (post-quantum) key encapsulation.
#[allow(unsafe_code)]
#[path = "gen/ml_kem_768.rs"]
pub mod ml_kem_768;
/// C ABI surface for NIST P-256 signing, verification, and key encoding.
#[allow(unsafe_code)]
#[path = "gen/p256.rs"]
pub mod p256;
/// C ABI surface for NIST P-384 signing, verification, and key encoding.
#[allow(unsafe_code)]
#[path = "gen/p384.rs"]
pub mod p384;
/// C ABI surface for NIST P-521 signing, verification, and key encoding.
#[allow(unsafe_code)]
#[path = "gen/p521.rs"]
pub mod p521;
/// C ABI surface for the SHA-384 and SHA-512 digests.
#[allow(unsafe_code)]
#[path = "gen/sha2.rs"]
pub mod sha2;
/// C ABI surface for the SHA-256 digest.
#[allow(unsafe_code)]
#[path = "gen/sha2_256.rs"]
pub mod sha2_256;
/// C ABI surface for SHA3-224, SHA3-384, and SHA3-512 digests.
#[allow(unsafe_code)]
#[path = "gen/sha3.rs"]
pub mod sha3;
/// C ABI surface for the SHA3-256 digest.
#[allow(unsafe_code)]
#[path = "gen/sha3_256.rs"]
pub mod sha3_256;
/// C ABI surface for X-Wing hybrid KEM suites.
#[allow(unsafe_code)]
#[path = "gen/x_wing.rs"]
pub mod x_wing;
