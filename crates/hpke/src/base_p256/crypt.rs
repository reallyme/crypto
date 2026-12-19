// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use super::{
    storage, Aead, CryptoError, Kdf, Kem, P256BasePlaintext, P256BaseRng, P256RecipientKey,
    SystemRandom, INFO_MAX_LEN, PLAINTEXT_MAX_LEN, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, TAG_LEN,
};
use crate::random::FixedRandomness;

const UNCOMPRESSED_POINT_PREFIX: u8 =
    crypto_core::contract_constants::hpke_internal::UNCOMPRESSED_POINT_PREFIX;

include!("../gen/p256_base.rs");

fn seal_record(
    public: &[u8],
    info: &[u8],
    plaintext: &[u8],
    rng: &mut impl P256BaseRng,
) -> SealResult {
    crypto_core::with_sensitive_stack(|| {
        validate_bounds(info, plaintext.len())?;
        validate_point_encoding(public, CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY)?;
        let public = <Kem as KemTrait>::PublicKey::from_bytes(public)
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY)?;
        let ciphertext_length = plaintext
            .len()
            .checked_add(TAG_LEN)
            .ok_or(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
        let mut ciphertext = storage::buffer(ciphertext_length)?;
        let mut randomness = Zeroizing::new([0; PRIVATE_KEY_LEN]);
        rng.fill(&mut randomness)?;
        let mut fixed = FixedRandomness::new(randomness.as_slice());
        let (enc, mut context) = hpke::setup_sender_with_rng::<Aead, Kdf, Kem>(
            &OpModeS::Base,
            &public,
            info,
            &mut fixed,
        )
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
        if !fixed.was_consumed_exactly() {
            return Err(CryptoError::BACKEND_INTERNAL);
        }
        let (message, tag_storage) = ciphertext.split_at_mut(plaintext.len());
        message.copy_from_slice(plaintext);
        let tag = context
            .seal_inout_detached(message.into(), &[])
            .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
        tag_storage.copy_from_slice(tag.to_bytes().as_slice());
        let mut encoded = [0; PUBLIC_KEY_LEN];
        enc.write_exact(&mut encoded);
        Ok(P256BaseSealed {
            enc: encoded,
            ciphertext: core::mem::take(&mut *ciphertext),
        })
    })
}

/// Open one record, exposing plaintext only after the complete tag verifies.
/// Clearing storage owns the copied ciphertext before the backend can write
/// unauthenticated plaintext, including on authentication failure or unwind.
pub fn open(
    recipient: &P256RecipientKey,
    enc: &[u8],
    info: &[u8],
    ciphertext: &[u8],
) -> OpenResult {
    crypto_core::with_sensitive_stack(|| {
        let plaintext_length = ciphertext
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(CryptoError::PRIMITIVE_MALFORMED_CIPHERTEXT)?;
        validate_bounds(info, plaintext_length)?;
        validate_point_encoding(enc, CryptoError::PRIMITIVE_MALFORMED_CIPHERTEXT)?;
        let enc = <Kem as KemTrait>::EncappedKey::from_bytes(enc)
            .map_err(|_| CryptoError::PRIMITIVE_MALFORMED_CIPHERTEXT)?;
        let private = <Kem as KemTrait>::PrivateKey::from_bytes(recipient.private_key())
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_PRIVATE_KEY)?;
        let mut context =
            hpke::setup_receiver::<Aead, Kdf, Kem>(&OpModeR::Base, &private, &enc, info)
                .map_err(|_| CryptoError::PRIMITIVE_AUTHENTICATION_FAILED)?;
        crate::open_record::open_record(&mut context, &[], ciphertext).map(P256BasePlaintext::new)
    })
}

fn validate_point_encoding(point: &[u8], invalid: CryptoError) -> Result<(), CryptoError> {
    if point.len() != PUBLIC_KEY_LEN || point.first() != Some(&UNCOMPRESSED_POINT_PREFIX) {
        return Err(invalid);
    }
    Ok(())
}

fn validate_bounds(info: &[u8], plaintext_length: usize) -> Result<(), CryptoError> {
    if info.len() > INFO_MAX_LEN || plaintext_length > PLAINTEXT_MAX_LEN {
        return Err(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED);
    }
    Ok(())
}
