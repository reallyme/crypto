// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::copy_inputs::copy_bytes;
use crate::{RsaPublicKeyDerEncoding, RsaPublicRepresentatives};
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoRsaPublicKeyDerEncodingIdentifier, CryptoRsaPublicRepresentativesRequest,
    CryptoRsaPublicRepresentativesResult,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

include!("../gen/representatives_inputs.rs");
