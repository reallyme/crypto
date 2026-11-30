// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! P-256 ECDSA signatures and ECDH key agreement.
//!
//! Private-key operations reserve 64 KiB on native targets and 192 KiB on WASM
//! for retired-stack clearing. Caller stacks also need headroom for live frames
//! and backend work.

mod constants;
mod jose_signature;
mod normalize_signature;
mod secure_enclave_handle;
mod sha256_digest;

pub use constants::{P256_SECRET_KEY_LEN, P256_SHA256_DIGEST_LEN, P256_SIGNATURE_DER_MAX_LEN};

#[cfg(feature = "native")]
mod import_pem;

#[cfg(any(feature = "native", feature = "wasm"))]
mod import_secret_key;

#[cfg(any(feature = "native", feature = "wasm"))]
pub use import_secret_key::generate_p256_keypair_from_secret_key;
pub use jose_signature::{
    p256_ecdsa_der_to_jose_signature, p256_ecdsa_jose_signature_to_der,
    P256_ECDSA_JOSE_SIGNATURE_LEN,
};
pub use normalize_signature::{
    normalize_p256_ecdsa_der_low_s, normalize_p256_ecdsa_jose_signature_low_s,
};
pub use secure_enclave_handle::{decode_se_handle, encode_se_handle, SE_HANDLE_PREFIX};
pub use sha256_digest::{P256Sha256Digest, P256Sha256DigestError};

#[cfg(any(feature = "native", feature = "wasm"))]
mod native;

#[cfg(any(feature = "native", feature = "wasm"))]
pub use native::{
    compress_p256, compress_public_key, decompress_p256, decompress_public_key,
    derive_p256_shared_secret, generate_p256_keypair, sign_p256_sha256_digest_low_s_der,
    sign_p256_sha256_message_low_s_der, verify_p256_sha256_digest_low_s_der,
    verify_p256_sha256_message_der_interoperable,
};
#[cfg(any(feature = "native", feature = "wasm"))]
#[allow(deprecated)]
pub use native::{
    sign_p256_der_prehash, sign_p256_digest_der, verify_p256_der_prehash, verify_p256_digest_der,
};

#[cfg(feature = "native")]
pub use import_pem::{
    compressed_public_key_from_private_key, private_key_from_pem, private_key_from_pkcs8_der,
    private_key_from_pkcs8_pem, private_key_from_sec1_der, private_key_from_sec1_pem,
    public_key_from_spki_der, public_key_from_spki_pem,
};

#[cfg(any(feature = "native", feature = "wasm"))]
pub use native::verify_p256_digest_der_interoperable;
