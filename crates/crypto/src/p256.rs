// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! P-256 root facade with signature and key agreement routed through operations.

use crypto_core::{Algorithm, CryptoError};
use zeroize::Zeroizing;

pub use crypto_p256::{
    decode_se_handle, encode_se_handle, normalize_p256_ecdsa_der_low_s,
    normalize_p256_ecdsa_jose_signature_low_s, p256_ecdsa_der_to_jose_signature,
    p256_ecdsa_jose_signature_to_der, P256_ECDSA_JOSE_SIGNATURE_LEN, P256_SECRET_KEY_LEN,
    P256_SHA256_DIGEST_LEN, P256_SIGNATURE_DER_MAX_LEN, SE_HANDLE_PREFIX,
};

#[cfg(any(feature = "native", feature = "wasm"))]
pub use crypto_p256::{compress_public_key, decompress_public_key};

#[cfg(any(feature = "native", feature = "wasm"))]
pub use crypto_p256::{
    sign_p256_sha256_digest_low_s_der, sign_p256_sha256_message_low_s_der,
    verify_p256_sha256_digest_low_s_der, P256Sha256Digest, P256Sha256DigestError,
};

#[cfg(feature = "native")]
pub use crypto_p256::{
    compressed_public_key_from_private_key, private_key_from_pem, private_key_from_pkcs8_der,
    private_key_from_pkcs8_pem, private_key_from_sec1_der, private_key_from_sec1_pem,
    public_key_from_spki_der, public_key_from_spki_pem,
};

include!("gen/p256_facade.rs");
