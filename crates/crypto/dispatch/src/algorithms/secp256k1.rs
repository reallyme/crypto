// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::needless_return)]
use crate::traits::SignatureAlgorithm;
use crate::CryptoError;
use zeroize::Zeroizing;

/// secp256k1 signature adapter.
pub(crate) struct Secp256k1Algo;

impl SignatureAlgorithm for Secp256k1Algo {
    fn generate_keypair() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        #[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
        {
            return crypto_secp256k1::try_generate_secp256k1_keypair();
        }

        #[cfg(not(any(feature = "native", all(feature = "wasm", target_arch = "wasm32"))))]
        {
            Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
        }
    }

    fn derive_keypair(secret: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        #[cfg(feature = "native")]
        {
            let secret_key =
                <&[u8; 32]>::try_from(secret).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
            return crypto_secp256k1::generate_secp256k1_keypair_from_secret_key(secret_key);
        }

        #[cfg(not(feature = "native"))]
        {
            let _ = secret;
            Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
        }
    }

    fn sign(secret: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        #[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
        {
            return crypto_secp256k1::sign_secp256k1(secret, msg);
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
            return crypto_secp256k1::verify_secp256k1(sig, msg, public);
        }

        #[cfg(not(any(feature = "native", all(feature = "wasm", target_arch = "wasm32"))))]
        {
            let _ = (public, msg, sig);
            Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
        }
    }
}
