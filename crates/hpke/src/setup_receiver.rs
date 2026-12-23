// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "backend-native")]

#[cfg(any(
    feature = "aead-aes128-gcm",
    feature = "aead-aes256-gcm",
    feature = "aead-chacha20-poly1305"
))]
use hpke::aead::{Aead as HpkeAead, AeadCtxR};
use hpke::kdf::Kdf as HpkeKdf;
use hpke::Kem as HpkeKem;
#[cfg(any(
    feature = "aead-aes128-gcm",
    feature = "aead-aes256-gcm",
    feature = "aead-chacha20-poly1305"
))]
use hpke::{Deserializable, OpModeR, PskBundle};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::identifiers::HpkeSuite;
use crate::types::{HpkeOpenOutput, HpkePskIdRef, HpkePskRef};
use crate::validation::{
    require_sealing_suite, validate_encapsulated_key, validate_private_key, validate_psk_schedule,
};
use crate::CryptoError;

include!("gen/setup_receiver_requests.rs");

include!("gen/setup_receiver_context.rs");

#[cfg(any(
    feature = "aead-aes128-gcm",
    feature = "aead-aes256-gcm",
    feature = "aead-chacha20-poly1305"
))]
struct TypedReceiverContext<Aead, Kdf, Kem>
where
    Aead: HpkeAead,
    Kdf: HpkeKdf,
    Kem: HpkeKem,
{
    inner: AeadCtxR<Aead, Kdf, Kem>,
}

#[cfg(any(
    feature = "aead-aes128-gcm",
    feature = "aead-aes256-gcm",
    feature = "aead-chacha20-poly1305"
))]
impl<Aead, Kdf, Kem> ReceiverContextBackend for TypedReceiverContext<Aead, Kdf, Kem>
where
    Aead: HpkeAead,
    Kdf: HpkeKdf,
    Kem: HpkeKem,
    AeadCtxR<Aead, Kdf, Kem>: Send,
{
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        // Decrypted plaintext and AEAD keystream blocks pass through backend
        // frames; clear them with the same budget as the context's KEM.
        crate::sensitive_stack::with_kem_stack::<Kem, _>(|| {
            crate::open_record::open_record(&mut self.inner, aad, ciphertext)
        })
    }
}

// The erased backend retains the concrete HPKE context, whose secret state
// zeroizes on drop. The marker exposes that destruction contract to adapters
// without making the underlying state accessible.
impl ZeroizeOnDrop for HpkeReceiverContext {}

include!("gen/setup_receiver_signatures.rs");

/// Establishes an RFC 9180 PSK-mode receiver context.
pub fn setup_receiver_psk(
    request: &HpkePskReceiverSetupRequest<'_>,
) -> Result<HpkeReceiverContext, CryptoError> {
    require_sealing_suite(request.suite)?;
    validate_encapsulated_key(request.suite, request.encapsulated_key)?;
    validate_private_key(request.suite, request.recipient_private_key)?;
    validate_psk_schedule(
        request.suite.kdf,
        request.info,
        &request.psk,
        &request.psk_id,
    )?;

    dispatch_kem!(request.suite.kem, setup_for_kem, request)
}

fn setup_for_kem<Kem>(
    request: &HpkePskReceiverSetupRequest<'_>,
) -> Result<HpkeReceiverContext, CryptoError>
where
    Kem: HpkeKem + Send + 'static,
{
    dispatch_kdf!(request.suite.kdf, setup_for_kdf, Kem, request)
}

fn setup_for_kdf<Kem, Kdf>(
    request: &HpkePskReceiverSetupRequest<'_>,
) -> Result<HpkeReceiverContext, CryptoError>
where
    Kem: HpkeKem + Send + 'static,
    Kdf: HpkeKdf + 'static,
{
    dispatch_sealing_aead!(request.suite.aead, setup_for, Kdf, Kem, request)
}

#[cfg(any(
    feature = "aead-aes128-gcm",
    feature = "aead-aes256-gcm",
    feature = "aead-chacha20-poly1305"
))]
fn setup_for<Aead, Kdf, Kem>(
    request: &HpkePskReceiverSetupRequest<'_>,
) -> Result<HpkeReceiverContext, CryptoError>
where
    Aead: HpkeAead + 'static,
    Kdf: HpkeKdf + 'static,
    Kem: HpkeKem + 'static,
    AeadCtxR<Aead, Kdf, Kem>: Send,
{
    crate::sensitive_stack::with_kem_stack::<Kem, _>(|| {
        let recipient_private_key =
            <Kem::PrivateKey as Deserializable>::from_bytes(request.recipient_private_key)
                .map_err(|_| CryptoError::PRIMITIVE_INVALID_PRIVATE_KEY)?;
        let encapsulated_key =
            <Kem::EncappedKey as Deserializable>::from_bytes(request.encapsulated_key)
                .map_err(|_| CryptoError::PRIMITIVE_MALFORMED_CIPHERTEXT)?;
        let psk_bundle = PskBundle::new(request.psk.as_slice(), request.psk_id.as_slice())
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_PARAMETER)?;
        let context = hpke::setup_receiver::<Aead, Kdf, Kem>(
            &OpModeR::Psk(psk_bundle),
            &recipient_private_key,
            &encapsulated_key,
            request.info,
        )
        .map_err(map_setup_error)?;

        Ok(HpkeReceiverContext {
            backend: Box::new(TypedReceiverContext { inner: context }),
            authentication_tag_len: request.suite.tag_len(),
        })
    })
}

#[cfg(any(
    feature = "aead-aes128-gcm",
    feature = "aead-aes256-gcm",
    feature = "aead-chacha20-poly1305"
))]
fn map_setup_error(error: hpke::HpkeError) -> CryptoError {
    match error {
        hpke::HpkeError::ValidationError
        | hpke::HpkeError::IncorrectInputLength(_, _)
        | hpke::HpkeError::DecapError => CryptoError::PRIMITIVE_MALFORMED_CIPHERTEXT,
        hpke::HpkeError::InvalidPskBundle => CryptoError::PRIMITIVE_INVALID_PARAMETER,
        hpke::HpkeError::EncapError
        | hpke::HpkeError::KdfOutputTooLong
        | hpke::HpkeError::MessageLimitReached
        | hpke::HpkeError::OpenError
        | hpke::HpkeError::SealError => CryptoError::PRIMITIVE_AUTHENTICATION_FAILED,
    }
}

#[cfg(test)]
#[path = "setup_receiver_tests.rs"]
mod tests;

#[cfg(all(
    kani,
    feature = "aead-aes128-gcm",
    feature = "kdf-hkdf-sha256",
    feature = "kem-x25519"
))]
#[path = "setup_receiver_proof_tests.rs"]
mod proof_tests;
