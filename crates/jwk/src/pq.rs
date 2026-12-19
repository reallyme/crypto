// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ReallyMe's intentionally ratified AKP JWK encodings for PQ public keys.

use crate::canonicalize_jwk::canonicalize_jwk;
use crate::{AkpJwk, CryptoError, JwkOptions};
use codec_base64url::bytes_to_base64url;
use crypto_core::Algorithm;

include!("gen/slh_identity.rs");
include!("gen/pq_encoders.rs");
