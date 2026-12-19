// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::AlgorithmError;
use zeroize::Zeroizing;

/// X-Wing ML-KEM-768 hybrid KEM adapter.
pub(crate) struct XWing768Algo;

impl XWing768Algo {
    /// Generate an X-Wing-768 keypair.
    pub(crate) fn generate_keypair() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), AlgorithmError> {
        crypto_x_wing::generate_x_wing_768_keypair()
    }

    /// Reconstruct an X-Wing-768 keypair from an existing 32-byte secret key.
    pub(crate) fn derive_keypair(
        secret: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), AlgorithmError> {
        crypto_x_wing::generate_x_wing_768_keypair_derand(secret)
    }

    /// Encapsulate using the public key.
    pub(crate) fn encapsulate(
        public_key: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), AlgorithmError> {
        let (ciphertext, shared_secret) = crypto_x_wing::x_wing_768_encapsulate(public_key)?;
        Ok((shared_secret, ciphertext))
    }

    /// Decapsulate using the secret key.
    pub(crate) fn decapsulate(
        ciphertext: &[u8],
        secret_key: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, AlgorithmError> {
        crypto_x_wing::x_wing_768_decapsulate(ciphertext, secret_key)
    }
}
