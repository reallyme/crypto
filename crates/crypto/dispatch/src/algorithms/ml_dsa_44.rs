// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::needless_return)]
use crate::traits::SignatureAlgorithm;
use crate::CryptoError;
use zeroize::Zeroizing;

/// ML-DSA-44 signature adapter.
pub(crate) struct MlDsa44Algo;

impl SignatureAlgorithm for MlDsa44Algo {
    fn generate_keypair() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        #[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
        {
            return crypto_ml_dsa_44::generate_ml_dsa_44_keypair();
        }

        #[cfg(not(any(feature = "native", all(feature = "wasm", target_arch = "wasm32"))))]
        {
            Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
        }
    }

    fn derive_keypair(secret: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        #[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
        {
            let seed =
                <&[u8; 32]>::try_from(secret).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
            return crypto_ml_dsa_44::generate_ml_dsa_44_keypair_from_seed(seed);
        }

        #[cfg(not(any(feature = "native", all(feature = "wasm", target_arch = "wasm32"))))]
        {
            let _ = secret;
            Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
        }
    }

    fn sign(secret: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        #[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
        {
            return crypto_ml_dsa_44::sign_ml_dsa_44(secret, msg);
        }

        #[cfg(not(any(feature = "native", all(feature = "wasm", target_arch = "wasm32"))))]
        {
            let _ = (secret, msg);
            Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
        }
    }

    fn verify(public: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        #[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
        {
            return crypto_ml_dsa_44::verify_ml_dsa_44(public, msg, sig);
        }

        #[cfg(not(any(feature = "native", all(feature = "wasm", target_arch = "wasm32"))))]
        {
            let _ = (public, msg, sig);
            Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
        }
    }
}
