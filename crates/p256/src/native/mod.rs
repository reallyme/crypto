// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[path = "../gen/agreement.rs"]
mod derive_shared_secret;
mod encoding;
#[path = "../gen/keypair.rs"]
mod keypair;
mod sign;
mod sign_digest;
mod verify;
mod verify_digest;

pub use derive_shared_secret::derive_p256_shared_secret;
pub use encoding::{compress_public_key, decompress_public_key};
pub use keypair::{generate_p256_keypair, generate_p256_keypair_from_secret_key};
pub use sign::sign_p256_sha256_message_der;
pub use sign::sign_p256_sha256_message_low_s_der;
pub use sign_digest::sign_p256_sha256_digest_low_s_der;
pub use verify::verify_p256_sha256_message_der_interoperable;
pub use verify_digest::verify_p256_sha256_digest_low_s_der;

mod verify_digest_interoperable;
pub use verify_digest_interoperable::verify_p256_digest_der_interoperable;
