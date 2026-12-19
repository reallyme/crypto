// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Operation families use the registered protocol numbers.

use super::OperationFamily;
use buffa::EnumValue;
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmFamily;

include!("../gen/operations/convert_family.rs");
