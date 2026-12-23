// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! BN254 Poseidon2 byte hashing compatible with ReallyMe ZK circuits.
#![cfg(feature = "poseidon2")]

//! Fixed-parameter BN254 Poseidon2 byte hashing.

pub use crypto_poseidon2::{hash_bytes, Poseidon2Digest, MAX_INPUT_BYTES};
