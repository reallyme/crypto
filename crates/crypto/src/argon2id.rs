// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Argon2id password-based key derivation, including platform-tuned cost
//! profiles and typed salt/secret/derived-key wrappers.
#![cfg(feature = "argon2id")]

//! Argon2id facade routes backed by the semantic KDF operation owner.

pub use crypto_argon2id::{
    resolve_mobile_profile_for_unlock, resolve_profile_params_for_platform,
    resolve_profile_params_with_caps, Argon2Caps, Argon2KdfVersion, Argon2ParamsProfile,
    Argon2PlatformClass, Argon2Profile, Argon2Salt, Argon2Secret, Argon2idDerivedKey,
    DeriveKeyRequest, ARGON2ID_DERIVED_KEY_LENGTH, ARGON2ID_SALT_MAX_LENGTH,
    ARGON2ID_SALT_MIN_LENGTH, ARGON2ID_SECRET_MAX_LENGTH, ARGON2ID_V1_LANES,
    ARGON2ID_V1_MEMORY_COST_KIB, ARGON2ID_V1_TIME_COST, ARGON2ID_V2_LANES,
    ARGON2ID_V2_MEMORY_COST_KIB, ARGON2ID_V2_TIME_COST,
};

pub use crate::operations::kdf::derive_argon2id;
pub use crate::operations::kdf::derive_argon2id_for_version;
