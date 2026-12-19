// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::error::CryptoWireError;
use crate::error_types::CryptoError;

impl From<CryptoError> for CryptoWireError {
    fn from(value: CryptoError) -> Self {
        Self::from_native(value)
    }
}
