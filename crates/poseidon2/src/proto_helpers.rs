// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Borrow the protected protobuf preimage directly for the fixed BN254 profile.

use crate::Poseidon2Digest;
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoPoseidon2HashRequest, CryptoPoseidon2HashResult,
};

impl TryFrom<&CryptoPoseidon2HashRequest> for Poseidon2Digest {
    type Error = CryptoError;

    fn try_from(request: &CryptoPoseidon2HashRequest) -> Result<Self, Self::Error> {
        // SecretBytes already owns and wipes the preimage. Keep admission in
        // hash_bytes so native and protobuf callers share one length check.
        crate::hash_bytes(&request.input)
    }
}

impl TryFrom<&Poseidon2Digest> for CryptoPoseidon2HashResult {
    type Error = CryptoError;
    fn try_from(value: &Poseidon2Digest) -> Result<Self, Self::Error> {
        let mut output = Self::default();
        output
            .digest
            .try_reserve_exact(value.as_bytes().len())
            .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
        output.digest.extend_from_slice(value.as_bytes())?;
        Ok(output)
    }
}
