// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Identity-only protobuf adapters; primitive inputs and operations are unchanged.

use crypto_proto::convert::UnsupportedProtoAlgorithm;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoRsaHashIdentifier, CryptoRsaPublicKeyDerEncodingIdentifier,
    RsaHashAlgorithm as ProtoRsaHash, RsaPublicKeyDerEncoding as ProtoRsaPublicKeyDerEncoding,
};

use crate::{RsaHash, RsaPublicKeyDerEncoding};

include!("gen/convert_identities.rs");
