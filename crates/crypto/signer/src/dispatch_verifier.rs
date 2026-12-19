// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::{Algorithm, CryptoError};
use zeroize::Zeroizing;

include!("gen/verifier.rs");

impl core::fmt::Debug for DispatchVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DispatchVerifier")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

impl Verifier for DispatchVerifier {
    fn alg(&self) -> Algorithm {
        self.alg
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        crypto_dispatch::verify(self.alg, &self.public_key, message, signature)
    }
}
