// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use argon2::{Algorithm, Argon2, Block, Params, Version};
use crypto_core::CryptoError;
use zeroize::Zeroizing;

use crate::constants::ARGON2ID_DERIVED_KEY_LENGTH;
use crate::material::{Argon2Salt, Argon2Secret, Argon2idDerivedKey};
use crate::profile::{Argon2KdfVersion, Argon2Profile};

include!("gen/derive_requests.rs");

include!("gen/derive.rs");

/// Derives a 32-byte key with Argon2id using the request's profile, secret, and
/// salt. Returns an error on invalid parameters or derivation failure. Derived
/// bytes are written directly into their final clearing owner.
pub fn derive_key(request: &DeriveKeyRequest<'_>) -> DerivationResult {
    // Explicit wiping can invalidate an owner between construction and use.
    // Reject it before allocating the memory matrix.
    Argon2Secret::validate(request.secret.as_bytes())?;
    Argon2Salt::validate(request.salt.as_bytes())?;
    let profile = request.profile;
    let (m_cost, t_cost, p_cost) = profile.params_tuple();

    let params = Params::new(m_cost, t_cost, p_cost, Some(ARGON2ID_DERIVED_KEY_LENGTH))
        .map_err(|_| crypto_core::CryptoError::PRIMITIVE_INVALID_PARAMETER)?;

    let block_count = params.block_count();
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    // The upstream convenience API allocates its memory matrix in an ordinary
    // Vec, which releases password-derived blocks without wiping them. Own the
    // matrix here so every initialized block is zeroized on success, failure,
    // or unwind before the allocation is returned to the allocator.
    let mut blocks = Vec::new();
    blocks
        .try_reserve_exact(block_count)
        .map_err(|_| crypto_core::CryptoError::BACKEND_INTERNAL)?;
    blocks.resize(block_count, Block::default());
    let mut blocks = Zeroizing::new(blocks);

    // Establish the final clearing owner before the backend writes any derived
    // bytes. Partial output is cleared if hashing returns an error.
    let mut output = Argon2idDerivedKey::zeroed();
    argon2
        .hash_password_into_with_memory(
            request.secret.as_bytes(),
            request.salt.as_bytes(),
            output.as_mut_slice(),
            blocks.as_mut_slice(),
        )
        .map_err(|_| crypto_core::CryptoError::BACKEND_INTERNAL)?;

    Ok(output)
}

/// Derives a 32-byte key from raw secret and salt bytes, selecting the profile
/// from the KDF version integer. Returns an error if the version is unrecognized,
/// the secret or salt length is invalid, or derivation fails.
pub fn derive_key_for_version(kdf_version: u32, secret: &[u8], salt: &[u8]) -> DerivationResult {
    let version = Argon2KdfVersion::try_from(kdf_version)?;
    let profile = Argon2Profile::from(version);

    let secret = Argon2Secret::from_slice(secret, profile)?;
    let salt = Argon2Salt::from_slice(salt, profile)?;

    derive_key(&DeriveKeyRequest {
        profile,
        secret: &secret,
        salt: &salt,
    })
}
