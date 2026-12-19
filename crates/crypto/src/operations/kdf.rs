// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Semantic owner for key-derivation operations.

use super::OperationError;
use crate::secret_material::{bind_operation_policy, SecretMaterialOperation};

include!("../gen/kdf_operations.rs");

#[cfg(all(feature = "pbkdf2", any(feature = "native", feature = "wasm")))]
/// Derives PBKDF2 output under the modern public work-factor policy.
fn derive_modern(
    request: &crypto_pbkdf2::Pbkdf2Request<'_>,
) -> Result<crypto_pbkdf2::Pbkdf2Output, OperationError> {
    // A typed request may have been constructed for standards-level vectors.
    // Reapply the same modern admission rule as the raw-input entry point.
    crypto_pbkdf2::Pbkdf2Iterations::from_u32_modern(request.iterations.as_u32(), request.prf)?;
    crypto_pbkdf2::derive_key(request)
}

#[cfg(all(feature = "pbkdf2", any(feature = "native", feature = "wasm")))]
/// Builds PBKDF2 owners under the modern policy, then derives key material.
fn derive_modern_from_raw(
    prf: crypto_pbkdf2::Pbkdf2Prf,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output_len: usize,
) -> Result<crypto_pbkdf2::Pbkdf2Output, OperationError> {
    let password = crypto_pbkdf2::Pbkdf2Password::from_slice(password, prf)?;
    let salt = crypto_pbkdf2::Pbkdf2Salt::from_slice(salt, prf)?;
    let iterations = crypto_pbkdf2::Pbkdf2Iterations::from_u32_modern(iterations, prf)?;
    crypto_pbkdf2::derive_key(&crypto_pbkdf2::Pbkdf2Request {
        prf,
        password: &password,
        salt: &salt,
        iterations,
        output_len,
    })
}
