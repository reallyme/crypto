// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Length in bytes of the Argon2id-derived key output (32 bytes).
pub use crypto_core::contract_constants::argon2id::ARGON2ID_DERIVED_KEY_LENGTH;
/// Maximum accepted salt length in bytes (32 bytes).
pub use crypto_core::contract_constants::argon2id::ARGON2ID_SALT_MAX_LENGTH;
/// Minimum accepted salt length in bytes (16 bytes).
pub use crypto_core::contract_constants::argon2id::ARGON2ID_SALT_MIN_LENGTH;
/// Maximum accepted secret length in bytes (one mebibyte).
pub use crypto_core::contract_constants::argon2id::ARGON2ID_SECRET_MAX_LENGTH;
/// V1 profile degree of parallelism (lanes).
pub use crypto_core::contract_constants::argon2id::ARGON2ID_V1_LANES;
/// V1 profile memory cost in KiB (262,144 KiB = 256 MiB).
pub use crypto_core::contract_constants::argon2id::ARGON2ID_V1_MEMORY_COST_KIB;
/// V1 profile time cost (number of passes).
pub use crypto_core::contract_constants::argon2id::ARGON2ID_V1_TIME_COST;
/// V2 profile degree of parallelism (lanes).
pub use crypto_core::contract_constants::argon2id::ARGON2ID_V2_LANES;
/// V2 profile memory cost in KiB (524,288 KiB = 512 MiB).
pub use crypto_core::contract_constants::argon2id::ARGON2ID_V2_MEMORY_COST_KIB;
/// V2 profile time cost (number of passes).
pub use crypto_core::contract_constants::argon2id::ARGON2ID_V2_TIME_COST;
