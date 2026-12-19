// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Domain identity conversion does not create secrets or select a backend.

use crypto_proto::convert::UnsupportedProtoAlgorithm;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoPrimeGroupIdentifier, PrimeGroup as ProtoPrimeGroup,
};

use super::PrimeGroup;

include!("../gen/operations/convert_prime_group.rs");
