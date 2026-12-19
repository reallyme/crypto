// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::{Algorithm, CryptoError};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

include!("gen/signer.rs");

impl core::fmt::Debug for DispatchSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DispatchSigner")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

impl Signer for DispatchSigner {
    fn alg(&self) -> Algorithm {
        self.alg
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        crypto_dispatch::sign(
            self.alg,
            self.secret_key.expose_secret().as_slice(),
            message,
        )
    }
}
