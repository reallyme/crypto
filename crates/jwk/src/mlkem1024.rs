// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ML-KEM-1024 → JWK adapter
//!
//! WARNING NON-STANDARD / BEST-EFFORT
//!
//! There is currently no official JOSE / JWK definition for
//! post-quantum KEM keys such as ML-KEM-1024.
//!
//! This encoding follows the ReallyMe AKP convention
//! and is intended for:
//! - DID Documents
//! - Wallet key registries
//! - Key agreement metadata
//! - Cross-language interoperability (TS / Go / Swift / Rust)
//!
//! JWK shape:
//!
//! ```json
//! {
//!   "kty": "AKP",
//!   "pub": "<base64url>",
//!   "alg": "ML-KEM-1024",
//!   "use": "enc"
//! }
//! ```

use crate::{CryptoError, JwkOptions};

use crate::canonicalize_jwk::canonicalize_jwk;
use codec_base64url::bytes_to_base64url;

pub use crate::jwk::MlKem1024Jwk;

include!("gen/mlkem1024_encoders.rs");
