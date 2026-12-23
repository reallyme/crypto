// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "proto")]

//! Registered suite identity without selecting an executable backend.

use crypto_proto::generated::proto::reallyme::crypto::v1::HpkeSuiteIdentifier;

use crate::{CryptoError, HpkeAeadId, HpkeKdfId, HpkeKemId, HpkeSuite};

include!("gen/convert_suite.rs");

fn component_number(number: i32) -> Result<u16, CryptoError> {
    if number == 0 {
        return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
    }
    u16::try_from(number).map_err(|_| CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
}
