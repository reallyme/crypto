// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::copy_inputs::{check_length, copy_bytes, read_algorithm};
use crate::AlgorithmError;
use crypto_core::Algorithm;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoPublicKeyToMultikeyRequest, CryptoPublicKeyToMultikeyResult,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

include!("../gen/encode_inputs.rs");

fn encode_result(
    algorithm: Algorithm,
    public_key: &[u8],
) -> Result<CryptoPublicKeyToMultikeyResult, AlgorithmError> {
    let mut encoded = Zeroizing::new(crate::public_key_to_multikey(algorithm, public_key)?);
    check_length(encoded.as_bytes())?;
    Ok(CryptoPublicKeyToMultikeyResult {
        multikey: core::mem::take(&mut *encoded).into_bytes().into(),
    })
}

impl TryFrom<&CryptoPublicKeyToMultikeyRequest> for PublicKeyToMultikeyInputs {
    type Error = AlgorithmError;

    fn try_from(value: &CryptoPublicKeyToMultikeyRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            algorithm: read_algorithm(value.algorithm.as_option())?,
            public_key: copy_bytes(&value.public_key)?,
        })
    }
}
