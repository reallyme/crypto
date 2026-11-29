// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Compile-only entrypoints keep unknown caller inputs visible through LTO.
// These exports belong only to the isolated inspection crate, never a package.
#[unsafe(no_mangle)]
pub fn group_operation(
    group: reallyme_crypto::prime_groups::PrimeGroup,
    scalar: &[u8],
    base: &[u8],
    offset: &[u8],
) {
    let _ = core::hint::black_box((|| -> Result<(), crypto_core::CryptoError> {
        let private = group.scalar(scalar)?;
        let base = group.element(base)?;
        let offset = group.element(offset)?;
        drop(private.multiply(&base)?);
        drop(private.public_element()?);
        drop(group.linear_combination(scalar, &base, &offset)?);
        Ok(())
    })());
}
#[unsafe(no_mangle)]
pub fn ecdsa_operation(
    curve: reallyme_crypto::ecdsa_explicit::EcdsaCurve,
    scalar: &[u8],
    peer: &[u8],
    input: reallyme_crypto::ecdsa_explicit::EcdsaInput<'_>,
    encoding: reallyme_crypto::ecdsa_explicit::EcdsaEncoding,
) {
    use reallyme_crypto::ecdsa_explicit::EcdsaKey;
    let _ = core::hint::black_box((|| -> Result<(), crypto_core::CryptoError> {
        let key = EcdsaKey::import(curve, scalar)?;
        drop(key.agree(peer)?);
        drop(key.sign(input, encoding)?);
        Ok(())
    })());
}
#[unsafe(no_mangle)]
pub fn leaf_operation(scalar: &[u8], peer: &[u8], message: &[u8]) {
    drop(core::hint::black_box(crypto_p256::sign_p256_der_prehash(
        scalar, message,
    )));
    drop(core::hint::black_box(
        crypto_p256::derive_p256_shared_secret(scalar, peer),
    ));
    drop(core::hint::black_box(
        crypto_p384::derive_p384_shared_secret(scalar, peer),
    ));
    drop(core::hint::black_box(
        crypto_p521::derive_p521_shared_secret(scalar, peer),
    ));
    drop(core::hint::black_box(
        crypto_p256::sign_p256_sha256_message_low_s_der(scalar, message),
    ));
    drop(core::hint::black_box(crypto_p384::sign_p384_der_prehash(
        scalar, message,
    )));
    drop(core::hint::black_box(crypto_p521::sign_p521_der_prehash(
        scalar, message,
    )));
}
#[unsafe(no_mangle)]
pub fn hpke_operation(
    suite: crypto_hpke::HpkeSuite,
    scalar: &[u8],
    peer: &[u8],
    message: &[u8],
    info: &[u8],
    aad: &[u8],
) {
    drop(core::hint::black_box(crypto_hpke::derive_keypair_from_ikm(
        suite, scalar,
    )));
    drop(core::hint::black_box(crypto_hpke::seal_base(
        &crypto_hpke::HpkeSealRequest {
            suite,
            recipient_public_key: peer,
            info,
            aad,
            plaintext: message,
        },
    )));
    drop(core::hint::black_box(crypto_hpke::open_base(
        &crypto_hpke::HpkeOpenRequest {
            suite,
            recipient_private_key: scalar,
            encapsulated_key: peer,
            info,
            aad,
            ciphertext: message,
        },
    )));
    drop(core::hint::black_box(
        crypto_hpke::base_p256::P256RecipientKey::import(scalar),
    ));
}

#[unsafe(no_mangle)]
pub fn import_and_keygen_operations(scalar: &[u8]) {
    drop(core::hint::black_box(crypto_p256::generate_p256_keypair()));
    drop(core::hint::black_box(crypto_p384::generate_p384_keypair()));
    drop(core::hint::black_box(crypto_p521::generate_p521_keypair()));
    #[cfg(not(target_arch = "wasm32"))]
    {
        drop(core::hint::black_box(
            crypto_p256::private_key_from_pkcs8_der(scalar),
        ));
        drop(core::hint::black_box(
            crypto_p256::private_key_from_sec1_der(scalar),
        ));
    }
    if let Ok(key) = <&[u8; 32]>::try_from(scalar) {
        drop(core::hint::black_box(
            crypto_p256::generate_p256_keypair_from_secret_key(key),
        ));
        #[cfg(not(target_arch = "wasm32"))]
        let _ = core::hint::black_box(crypto_p256::compressed_public_key_from_private_key(key));
    }
    if let Ok(key) = <&[u8; 48]>::try_from(scalar) {
        drop(core::hint::black_box(
            crypto_p384::generate_p384_keypair_from_secret_key(key),
        ));
    }
    if let Ok(key) = <&[u8; 66]>::try_from(scalar) {
        drop(core::hint::black_box(
            crypto_p521::generate_p521_keypair_from_secret_key(key),
        ));
    }
}
#[unsafe(no_mangle)]
pub fn hpke_context_operations(
    suite: crypto_hpke::HpkeSuite,
    scalar: &[u8],
    peer: &[u8],
    message: &[u8],
    info: &[u8],
    psk_bytes: &[u8],
    psk_id_bytes: &[u8],
    output_length: usize,
) {
    drop(core::hint::black_box(crypto_hpke::sender_export(
        &crypto_hpke::HpkeSenderExportRequest {
            suite,
            recipient_public_key: peer,
            info,
            exporter_context: message,
            output_length,
        },
    )));
    drop(core::hint::black_box(crypto_hpke::receiver_export(
        &crypto_hpke::HpkeReceiverExportRequest {
            suite,
            recipient_private_key: scalar,
            encapsulated_key: peer,
            info,
            exporter_context: message,
            output_length,
        },
    )));
    if let (Ok(psk), Ok(psk_id)) = (
        crypto_hpke::HpkePskRef::new(psk_bytes),
        crypto_hpke::HpkePskIdRef::new(psk_id_bytes),
    ) {
        drop(core::hint::black_box(crypto_hpke::setup_sender_psk(
            &crypto_hpke::HpkePskSenderSetupRequest {
                suite,
                recipient_public_key: peer,
                info,
                psk,
                psk_id,
            },
        )));
    }
    if let (Ok(psk), Ok(psk_id)) = (
        crypto_hpke::HpkePskRef::new(psk_bytes),
        crypto_hpke::HpkePskIdRef::new(psk_id_bytes),
    ) {
        drop(core::hint::black_box(crypto_hpke::setup_receiver_psk(
            &crypto_hpke::HpkePskReceiverSetupRequest {
                suite,
                recipient_private_key: scalar,
                encapsulated_key: peer,
                info,
                psk,
                psk_id,
            },
        )));
    }
    drop(core::hint::black_box(
        crypto_hpke::base_p256::P256RecipientKey::generate(),
    ));
    drop(core::hint::black_box(crypto_hpke::base_p256::seal(
        peer, info, message,
    )));
    if let Ok(key) = crypto_hpke::base_p256::P256RecipientKey::import(scalar) {
        drop(core::hint::black_box(crypto_hpke::base_p256::open(
            &key, peer, info, message,
        )));
    }
}
