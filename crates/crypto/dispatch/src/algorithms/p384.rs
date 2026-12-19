// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::needless_return)]

use crate::traits::SignatureAlgorithm;
use crate::CryptoError;
use zeroize::Zeroizing;

/// NIST P-384 (secp384r1) signature adapter.
pub(crate) struct P384Algo;

impl SignatureAlgorithm for P384Algo {
    fn generate_keypair() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        #[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
        {
            return crypto_p384::generate_p384_keypair();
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
                <&[u8; 48]>::try_from(secret).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)?;
            return crypto_p384::generate_p384_keypair_from_secret_key(secret_key);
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
            return crypto_p384::sign_p384_sha384_message_der(secret, msg);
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
            return crypto_p384::verify_p384_sha384_message_der(sig, msg, public);
        }

        #[cfg(not(any(feature = "native", all(feature = "wasm", target_arch = "wasm32"))))]
        {
            let _ = (public, msg, sig);
            Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
        }
    }
}

impl P384Algo {
    /// Derive the P-384 ECDH shared secret; the returned value zeroizes on
    /// drop and must be passed through a protocol KDF before key use.
    pub(crate) fn derive_shared_secret(
        secret_key: &[u8],
        public_key: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        #[cfg(any(feature = "native", all(feature = "wasm", target_arch = "wasm32")))]
        {
            return crypto_p384::derive_p384_shared_secret(secret_key, public_key);
        }

        #[cfg(not(any(feature = "native", all(feature = "wasm", target_arch = "wasm32"))))]
        {
            let _ = (secret_key, public_key);
            Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
        }
    }
}
