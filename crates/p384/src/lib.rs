// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! NIST P-384 ECDSA / ES384 and ECDH primitive.
//!
//! Private-key operations reserve 192 KiB for retired-stack clearing. Caller stacks also need headroom for live frames
//! and backend work.

#![forbid(unsafe_code)]

mod constants;

#[cfg(feature = "native")]
#[path = "gen/agreement.rs"]
mod derive_shared_secret;
#[cfg(feature = "native")]
mod encoding;
#[cfg(feature = "native")]
#[path = "gen/keypair.rs"]
mod keypair;
#[cfg(feature = "native")]
mod sign;
#[cfg(feature = "native")]
mod verify;

pub use constants::{
    P384_PUBLIC_KEY_COMPRESSED_LEN, P384_PUBLIC_KEY_RAW_LEN, P384_PUBLIC_KEY_UNCOMPRESSED_LEN,
    P384_SECRET_KEY_LEN, P384_SHARED_SECRET_LEN, P384_SIGNATURE_DER_MAX_LEN,
};
#[cfg(feature = "native")]
pub use derive_shared_secret::derive_p384_shared_secret;
#[cfg(feature = "native")]
pub use encoding::{compress_public_key, decompress_public_key};
#[cfg(feature = "native")]
pub use keypair::{generate_p384_keypair, generate_p384_keypair_from_secret_key};
#[cfg(feature = "native")]
pub use sign::sign_p384_sha384_message_der;
#[cfg(feature = "native")]
pub use verify::verify_p384_sha384_message_der;

#[cfg(feature = "native")]
mod verify_digest_interoperable;
#[cfg(feature = "native")]
pub use verify_digest_interoperable::verify_p384_digest_der_interoperable;
