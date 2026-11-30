// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Purpose of the random output being generated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RngOutputKind {
    /// Generic random bytes with no fixed length.
    Generic,
    /// A 12-byte AEAD nonce.
    AeadNonce12,
    /// A 16-byte Argon2 salt.
    Argon2Salt16,
    /// A 32-byte Argon2 salt.
    Argon2Salt32,
    /// A 32-byte AES-256-GCM key.
    Aes256GcmKey,
    /// A 64-byte ML-KEM-1024 seed.
    MlKem1024Seed,
    /// A 32-byte ML-DSA-87 seed.
    MlDsa87Seed,
    /// A 32-byte Ed25519 private seed.
    Ed25519Seed,
    /// One 16-byte SLH-DSA-SHA2-128s key-generation seed component.
    SlhDsaSha2_128sSeed,
    /// One 32-byte SLH-DSA key-generation seed component.
    SlhDsaSeed32,
    /// One 24-byte SLH-DSA key-generation seed component.
    SlhDsaSeed24,
    /// One 16-byte SLH-DSA key-generation seed component.
    SlhDsaSeed16,
}

impl core::fmt::Display for RngOutputKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let detail = match self {
            RngOutputKind::Generic => "random bytes",
            RngOutputKind::AeadNonce12 => "AEAD nonce",
            RngOutputKind::Argon2Salt16 => "Argon2 16-byte salt",
            RngOutputKind::Argon2Salt32 => "Argon2 32-byte salt",
            RngOutputKind::Aes256GcmKey => "AES-256-GCM key",
            RngOutputKind::MlKem1024Seed => "ML-KEM-1024 seed",
            RngOutputKind::MlDsa87Seed => "ML-DSA-87 seed",
            RngOutputKind::Ed25519Seed => "Ed25519 seed",
            RngOutputKind::SlhDsaSha2_128sSeed => "SLH-DSA-SHA2-128s seed",
            RngOutputKind::SlhDsaSeed32 => "SLH-DSA seed (32 bytes)",
            RngOutputKind::SlhDsaSeed24 => "SLH-DSA seed (24 bytes)",
            RngOutputKind::SlhDsaSeed16 => "SLH-DSA seed (16 bytes)",
        };
        write!(f, "{detail}")
    }
}
