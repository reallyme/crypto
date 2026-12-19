// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::{sec1_encodings, CryptoError};
use p384::elliptic_curve::sec1::ToSec1Point;
use p384::PublicKey;

use crate::{P384_PUBLIC_KEY_COMPRESSED_LEN, P384_PUBLIC_KEY_UNCOMPRESSED_LEN};

// Backend parsers also accept compact (0x05) points. Admit only the SEC1
// encodings supported by this API before curve validation, so byte-based key
// identities cannot be bypassed through that extra representation.
pub(super) fn parse_public_key(bytes: &[u8]) -> Result<PublicKey, CryptoError> {
    if !sec1_encodings::p384(bytes) {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }
    PublicKey::from_sec1_bytes(bytes).map_err(|_| CryptoError::PRIMITIVE_INVALID_KEY)
}

include!("gen/sec1.rs");
