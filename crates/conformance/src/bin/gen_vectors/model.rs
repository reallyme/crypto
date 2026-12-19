// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

include!("gen/models.rs");

/// Deterministic ML-KEM known-answer data for one variant.
struct MlKemKat {
    ciphertext: Vec<u8>,
    shared_secret: Vec<u8>,
    tampered_ciphertext: Vec<u8>,
    tampered_shared_secret: Vec<u8>,
}

struct GeneratedKeys {
    p256_public: Vec<u8>,
    p256_secret: Vec<u8>,
    p256_peer_public: Vec<u8>,
    p256_peer_secret: Vec<u8>,
    p384_public: Vec<u8>,
    p384_secret: Vec<u8>,
    p384_peer_public: Vec<u8>,
    p384_peer_secret: Vec<u8>,
    p521_public: Vec<u8>,
    p521_secret: Vec<u8>,
    p521_peer_public: Vec<u8>,
    p521_peer_secret: Vec<u8>,
    ed25519_public: Vec<u8>,
    ed25519_secret: Vec<u8>,
    secp256k1_public: Vec<u8>,
    secp256k1_secret: Vec<u8>,
    x25519_public: Vec<u8>,
    x25519_secret: Vec<u8>,
    x25519_peer_public: Vec<u8>,
    x25519_peer_secret: Vec<u8>,
    ml_dsa_44_public: Vec<u8>,
    ml_dsa_44_secret: Vec<u8>,
    ml_dsa_65_public: Vec<u8>,
    ml_dsa_65_secret: Vec<u8>,
    ml_dsa_87_public: Vec<u8>,
    ml_dsa_87_secret: Vec<u8>,
    slh_dsa_sha2_128s_public: Vec<u8>,
    slh_dsa_sha2_128s_secret: Vec<u8>,
    mlkem512_public: Vec<u8>,
    mlkem512_secret: Vec<u8>,
    mlkem768_public: Vec<u8>,
    mlkem768_secret: Vec<u8>,
    mlkem1024_public: Vec<u8>,
    mlkem1024_secret: Vec<u8>,
}
