// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::CryptoError;
use crypto_core::Algorithm;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoKeyAlgorithmIdentifier, KeyAlgorithm,
};
use zeroize::Zeroizing;

// Borrowing the optional value avoids coupling to generated boxed/inline storage.
pub(super) fn read_algorithm(
    value: Option<&CryptoKeyAlgorithmIdentifier>,
) -> Result<Algorithm, CryptoError> {
    let value = value.ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
    Algorithm::try_from(value)
}

pub(super) fn write_algorithm(value: Algorithm) -> CryptoKeyAlgorithmIdentifier {
    CryptoKeyAlgorithmIdentifier {
        algorithm: KeyAlgorithm::from(value).into(),
    }
}

pub(super) fn check_length(bytes: &[u8]) -> Result<(), CryptoError> {
    u32::try_from(bytes.len())
        .map(|_| ())
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)
}

pub(super) fn copy_bytes(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut output = Zeroizing::new(Vec::new());
    check_length(bytes)?;
    output
        .try_reserve_exact(bytes.len())
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    output.extend_from_slice(bytes);
    Ok(output)
}

pub(super) fn copy_text(bytes: &[u8]) -> Result<Zeroizing<String>, CryptoError> {
    check_length(bytes)?;
    let text = core::str::from_utf8(bytes).map_err(|_| CryptoError::PRIMITIVE_INVALID_ENCODING)?;
    let mut output = Zeroizing::new(String::new());
    output
        .try_reserve_exact(text.len())
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    output.push_str(text);
    Ok(output)
}
