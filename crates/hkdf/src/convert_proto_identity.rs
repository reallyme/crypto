// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Identity-only protobuf adapters; primitive inputs and operations are unchanged.

use crypto_proto::convert::UnsupportedProtoAlgorithm;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoHkdfSuiteIdentifier, HashAlgorithm,
};

use crate::HkdfSuite;

include!("gen/convert_hkdf_hash.rs");
