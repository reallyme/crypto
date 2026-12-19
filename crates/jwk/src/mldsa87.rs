// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ML-DSA-87 → JWK adapter
//!
//! WARNING NON-STANDARD / BEST-EFFORT
//!
//! There is currently no RFC-standard JWK representation for
//! post-quantum signature schemes such as ML-DSA-87.
//!
//! This encoding follows the ReallyMe AKP convention and is intended for:
//! - DID documents
//! - Wallet key registries
//! - Cross-language interoperability (TS / Go / Swift / Rust)
//!
//! JWK shape:
//!
//! ```json
//! {
//!   "kty": "AKP",
//!   "pub": "<base64url>",
//!   "alg": "ML-DSA-87",
//!   "use": "sig"
//! }
//! ```

use crate::{CryptoError, JwkOptions};

use crate::canonicalize_jwk::canonicalize_jwk;
use codec_base64url::bytes_to_base64url;

pub use crate::jwk::MlDsa87Jwk;

include!("gen/mldsa87_encoders.rs");
