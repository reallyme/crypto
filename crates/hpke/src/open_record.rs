// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use hpke::{
    aead::{Aead, AeadCtxR, AeadTag},
    kdf::Kdf,
    Deserializable, Kem,
};
use zeroize::Zeroizing;

use crate::CryptoError;

pub(crate) fn open_record<A: Aead, D: Kdf, K: Kem>(
    context: &mut AeadCtxR<A, D, K>,
    aad: &[u8],
    record: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    crypto_core::open_record::hpke(record, |output, tag| {
        let tag = AeadTag::<A>::from_bytes(tag)
            .map_err(|_| CryptoError::PRIMITIVE_MALFORMED_CIPHERTEXT)?;
        context
            .open_inout_detached(output.into(), aad, &tag)
            .map_err(|_| CryptoError::PRIMITIVE_AUTHENTICATION_FAILED)
    })
}
