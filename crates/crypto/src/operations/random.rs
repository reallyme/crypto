// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Semantic owner for operating-system randomness requests.

use crypto_core::RngOutputKind;

use super::OperationError;
use crate::secret_material::{
    bind_operation_policy, bind_random_fill_policy, SecretMaterialOperation,
};

/// Fills `output` with cryptographically secure random bytes.
pub fn fill_bytes(output: &mut [u8], kind: RngOutputKind) -> Result<(), OperationError> {
    kind.validate_length(output.len())?;
    let _policy = bind_random_fill_policy(kind);
    #[cfg(feature = "csprng")]
    {
        use crypto_csprng::{OsSecureRandom, SecureRandom};

        let mut rng = OsSecureRandom;
        rng.fill_secure(output, kind)
            .map_err(|_| randomness_unavailable())
    }

    #[cfg(not(feature = "csprng"))]
    {
        let _ = (output, kind);
        Err(unsupported_algorithm())
    }
}

include!("../gen/random_operations.rs");

fn randomness_unavailable() -> OperationError {
    crypto_core::CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE
}

#[cfg(not(feature = "csprng"))]
fn unsupported_algorithm() -> OperationError {
    crypto_core::CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM
}
