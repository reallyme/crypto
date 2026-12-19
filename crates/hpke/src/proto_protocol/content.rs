// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Call content borrows a separately owned live context; no state can be imported.

use super::requests::{check_length, copy_into};
use crate::{CryptoError, HpkeOpenOutput, HpkeReceiverContext, HpkeSenderContext};
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoHpkeReceiverOpenRequest, CryptoHpkeReceiverOpenResult, CryptoHpkeSenderSealRequest,
    CryptoHpkeSenderSealResult,
};

include!("../gen/proto_protocol/content_requests.rs");
include!("../gen/proto_protocol/content_calls.rs");
