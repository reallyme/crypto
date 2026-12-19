// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Schema policy descriptors preserve native policy and never authorize execution.

use crate::CryptoError;
use crate::RngOutputKind;
use buffa::EnumValue;
use crypto_proto::generated::proto::reallyme::crypto::v1::RngOutputKind as ProtoRngOutputKind;

include!("../gen/random_conversion.rs");
