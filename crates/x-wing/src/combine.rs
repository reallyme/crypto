// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::CryptoError;
use zeroize::Zeroizing;

use crate::suite::{ML_KEM_SHARED_SECRET_LEN, X25519_KEY_LEN, X_WING_LABEL};

pub(crate) fn combine_shared_secret(
    ml_kem_shared_secret: &[u8],
    x25519_shared_secret: &[u8; X25519_KEY_LEN],
    x25519_ciphertext: &[u8; X25519_KEY_LEN],
    x25519_public_key: &[u8; X25519_KEY_LEN],
    failure_kind: CryptoError,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ml_kem_shared_secret.len() != ML_KEM_SHARED_SECRET_LEN {
        return Err(failure_kind);
    }

    // Absorb the specified fields in order without materializing another
    // concatenated copy of both secrets. The hasher wipes on early return.
    let mut hasher = crypto_sha3_256::Sha3_256Hasher::new();
    hasher.update(ml_kem_shared_secret)?;
    hasher.update(x25519_shared_secret)?;
    hasher.update(x25519_ciphertext)?;
    hasher.update(x25519_public_key)?;
    hasher.update(X_WING_LABEL)?;
    crate::buffer::copy_secret(hasher.finalize()?.as_bytes())
}
