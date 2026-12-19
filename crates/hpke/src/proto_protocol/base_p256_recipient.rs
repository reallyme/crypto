// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fixed-profile recipient lifecycle returns the existing non-exportable owner.

use super::requests::copy_into;
use crate::base_p256::{P256BaseRng, P256RecipientKey, PRIVATE_KEY_LEN};
use crate::HpkeError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoHpkeP256BasePublicKey, CryptoHpkeP256BaseRecipientGenerateRequest,
    CryptoHpkeP256BaseRecipientImportRequest,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

include!("../gen/proto_protocol/recipient_calls.rs");

impl TryFrom<&CryptoHpkeP256BaseRecipientImportRequest> for P256BaseRecipientImportInputs {
    type Error = HpkeError;

    fn try_from(value: &CryptoHpkeP256BaseRecipientImportRequest) -> Result<Self, Self::Error> {
        if value.private_key.len() != PRIVATE_KEY_LEN {
            return Err(HpkeError::PRIMITIVE_INVALID_PRIVATE_KEY);
        }
        let mut owner = Self {
            private_key: Zeroizing::new([0; PRIVATE_KEY_LEN]),
        };
        // The exact-width check precedes the fixed-array copy. Range validation
        // remains native and no scalar normalization or padding is performed.
        owner.private_key.copy_from_slice(&value.private_key);
        Ok(owner)
    }
}

fn with_public_descriptor(
    recipient: P256RecipientKey,
) -> Result<P256BaseRecipientOutput, HpkeError> {
    let descriptor = CryptoHpkeP256BasePublicKey::try_from(&recipient)?;
    Ok((recipient, descriptor))
}
