// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Semantic owner for hash operations.

use crypto_core::HashAlgorithm;

use super::OperationError;
#[cfg(any(feature = "sha2", feature = "sha3"))]
use crate::secret_material::{bind_operation_policy, SecretMaterialOperation};

include!("../gen/shake_operations.rs");
include!("../gen/hash_operations.rs");

// A digest can itself be key material. Copy straight from the fixed-width
// guard into a clearing destination without an intermediate stack array.
#[cfg(any(feature = "sha2", feature = "sha3"))]
fn guarded_digest(bytes: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, OperationError> {
    let mut output = zeroize::Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(bytes.len())
        .map_err(|_| OperationError::BACKEND_INTERNAL)?;
    output.extend_from_slice(bytes);
    Ok(output)
}
