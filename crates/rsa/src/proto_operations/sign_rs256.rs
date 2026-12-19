// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::RsaSigningKey;
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoRsaPkcs1v15Sha256SignRequest, CryptoRsaPkcs1v15Sha256SignResult,
    CryptoRsaSigningKeyImportRequest, CryptoRsaSigningKeyImportResult,
};
use zeroize::ZeroizeOnDrop;

include!("../gen/signing_inputs.rs");
