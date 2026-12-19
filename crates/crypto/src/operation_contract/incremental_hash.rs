// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Stateful generated-contract adapter for local incremental hashing.
//!
//! The context belongs to its caller. It has no serialized state or global
//! handle table; generated messages describe its inputs and result exactly.

use buffa::{EnumValue, MessageField};
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_algorithm_identifier::Algorithm, CryptoAlgorithmIdentifier,
    CryptoHashResult, CryptoIncrementalHashFinalizeRequest, CryptoIncrementalHashStartRequest,
    CryptoIncrementalHashUpdateRequest, CryptoIncrementalHashUpdateResult, HashAlgorithm,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("../gen/incremental.rs");
