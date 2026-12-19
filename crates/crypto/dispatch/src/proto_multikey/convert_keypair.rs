// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::copy_inputs::{check_length, read_algorithm, write_algorithm};
use crate::AlgorithmError;
use buffa::MessageField;
use crypto_core::Algorithm;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoGenerateMultikeyKeypairRequest, CryptoGenerateMultikeyKeypairResult,
};

include!("../gen/generate_inputs.rs");

impl TryFrom<&CryptoGenerateMultikeyKeypairRequest> for GenerateMultikeyKeypairInputs {
    type Error = AlgorithmError;

    fn try_from(value: &CryptoGenerateMultikeyKeypairRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            algorithm: read_algorithm(value.algorithm.as_option())?,
        })
    }
}

fn generate_result(
    algorithm: Algorithm,
) -> Result<CryptoGenerateMultikeyKeypairResult, AlgorithmError> {
    let mut native = crate::generate_multikey_keypair(algorithm)?;
    check_length(&native.public_key)?;
    check_length(&native.secret_key)?;
    check_length(native.public_key_multikey.as_bytes())?;

    // Consume each allocation only after all fallible checks. Both owners wipe
    // on drop, including a partially transferred result during unwinding.
    Ok(CryptoGenerateMultikeyKeypairResult {
        algorithm: MessageField::some(write_algorithm(algorithm)),
        public_key: core::mem::take(&mut native.public_key).into(),
        secret_key: core::mem::take(&mut native.secret_key).into(),
        public_key_multikey: core::mem::take(&mut native.public_key_multikey)
            .into_bytes()
            .into(),
    })
}
