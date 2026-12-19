// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Schema policy descriptors preserve native policy and never authorize execution.

use super::PlatformKeyOperation;
use buffa::EnumValue;
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::PlatformKeyOperation as ProtoPlatformKeyOperation;

include!("../../gen/operations/convert_platform_key.rs");
