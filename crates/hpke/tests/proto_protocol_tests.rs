// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs, clippy::expect_used)]
#![cfg(feature = "proto")]
use buffa::{EnumValue, Enumeration};
use crypto_hpke::{
    CryptoError, HpkeAeadId, HpkeComponentSupport, HpkeKdfId, HpkeKemId, HpkeSuite,
    HPKE_REGISTERED_AEADS, HPKE_REGISTERED_KDFS, HPKE_REGISTERED_KEMS,
};
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    HpkeAeadId as ProtoAead, HpkeComponentSupport as ProtoSupport, HpkeKdfId as ProtoKdf,
    HpkeKemId as ProtoKem, HpkeSuiteIdentifier,
};

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn component_support_has_total_generated_parity() {
    for value in ProtoSupport::values() {
        let converted = HpkeComponentSupport::try_from(EnumValue::from(*value));
        if value.to_i32() == 0 {
            assert_eq!(converted, Err(CryptoError::PRIMITIVE_INVALID_PARAMETER));
        } else {
            assert_eq!(
                ProtoSupport::from(converted.expect("known support")),
                *value
            );
        }
    }
    for unknown in [i32::MIN, -1, 1, 99, i32::MAX] {
        assert_eq!(
            HpkeComponentSupport::try_from(EnumValue::<ProtoSupport>::from(unknown)),
            Err(CryptoError::PRIMITIVE_INVALID_PARAMETER)
        );
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_registered_component_matches_the_schema_and_build_relative_support() {
    assert_registry::<ProtoKem, HpkeKemId>(&HPKE_REGISTERED_KEMS);
    assert_registry::<ProtoKdf, HpkeKdfId>(&HPKE_REGISTERED_KDFS);
    assert_registry::<ProtoAead, HpkeAeadId>(&HPKE_REGISTERED_AEADS);
    for value in HPKE_REGISTERED_KEMS {
        assert_eq!(
            crypto_hpke::proto_protocol::kem_capability(value)
                .expect("registered KEM")
                .support
                .as_known(),
            Some(ProtoSupport::from(value.support()))
        );
    }
    for value in HPKE_REGISTERED_KDFS {
        assert_eq!(
            crypto_hpke::proto_protocol::kdf_capability(value)
                .expect("registered KDF")
                .support
                .as_known(),
            Some(ProtoSupport::from(value.support()))
        );
    }
    for value in HPKE_REGISTERED_AEADS {
        assert_eq!(
            crypto_hpke::proto_protocol::aead_capability(value)
                .expect("registered AEAD")
                .support
                .as_known(),
            Some(ProtoSupport::from(value.support()))
        );
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn all_compound_and_mls_alias_constants_round_trip_exactly() {
    let suites = [
        crypto_hpke::HPKE_DHKEM_P256_HKDF_SHA256_AES128GCM,
        crypto_hpke::HPKE_DHKEM_P256_HKDF_SHA256_AES256GCM,
        crypto_hpke::HPKE_DHKEM_P384_HKDF_SHA384_AES256GCM,
        crypto_hpke::HPKE_DHKEM_P521_HKDF_SHA512_AES256GCM,
        crypto_hpke::HPKE_DHKEM_X25519_HKDF_SHA256_AES128GCM,
        crypto_hpke::HPKE_DHKEM_X25519_HKDF_SHA256_CHACHA20POLY1305,
        crypto_hpke::HPKE_MLKEM512_HKDF_SHA256_AES128GCM,
        crypto_hpke::HPKE_XWING_HKDF_SHA256_CHACHA20POLY1305,
        crypto_hpke::HPKE_XWING_HKDF_SHA384_AES256GCM,
        crypto_hpke::HPKE_MLKEM768_SHAKE256_AES256GCM,
        crypto_hpke::HPKE_MLKEM768_HKDF_SHA384_AES256GCM,
        crypto_hpke::HPKE_MLKEM1024_SHAKE256_AES256GCM,
        crypto_hpke::HPKE_MLKEM1024_HKDF_SHA384_AES256GCM,
        crypto_hpke::HPKE_MLKEM768P256_SHAKE256_AES256GCM,
        crypto_hpke::HPKE_MLKEM1024P384_SHAKE256_AES256GCM,
        crypto_hpke::HPKE_MLKEM1024P384_HKDF_SHA384_AES256GCM,
        crypto_hpke::MLS_192_MLKEM1024_AES256GCM_SHA384_P384,
        crypto_hpke::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
        crypto_hpke::MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384,
        crypto_hpke::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
        crypto_hpke::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519,
    ];
    assert_eq!(suites.len(), 21);
    for suite in suites {
        let wire = HpkeSuiteIdentifier::try_from(suite).expect("registered triple");
        assert_eq!(HpkeSuite::try_from(&wire), Ok(suite));
        assert_eq!(wire.kem.to_i32(), i32::from(suite.kem_id()));
        assert_eq!(wire.kdf.to_i32(), i32::from(suite.kdf_id()));
        assert_eq!(wire.aead.to_i32(), i32::from(suite.aead_id()));
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn protocol_results_and_requests_retain_clearing_ownership() {
    fn cleanup<T: zeroize::ZeroizeOnDrop>() {}
    cleanup::<crypto_proto::generated::proto::reallyme::crypto::v1::CryptoHpkePskSenderSetupRequest>(
    );
    cleanup::<crypto_proto::generated::proto::reallyme::crypto::v1::CryptoHpkePskSenderSetupResult>(
    );
    cleanup::<
        crypto_proto::generated::proto::reallyme::crypto::v1::CryptoHpkePskReceiverSetupRequest,
    >();
    cleanup::<crypto_proto::generated::proto::reallyme::crypto::v1::CryptoHpkePskReceiverSetupResult>(
    );
    cleanup::<crypto_proto::generated::proto::reallyme::crypto::v1::CryptoHpkeSenderSealRequest>();
    cleanup::<crypto_proto::generated::proto::reallyme::crypto::v1::CryptoHpkeSenderSealResult>();
    cleanup::<crypto_proto::generated::proto::reallyme::crypto::v1::CryptoHpkeReceiverOpenRequest>(
    );
    cleanup::<crypto_proto::generated::proto::reallyme::crypto::v1::CryptoHpkeReceiverOpenResult>();
    cleanup::<crypto_proto::generated::proto::reallyme::crypto::v1::CryptoHpkeP256BaseCapabilities>(
    );
    cleanup::<crypto_proto::generated::proto::reallyme::crypto::v1::CryptoHpkeP256BasePublicKey>();
    cleanup::<crypto_proto::generated::proto::reallyme::crypto::v1::CryptoHpkeP256BaseSealRequest>(
    );
    cleanup::<crypto_proto::generated::proto::reallyme::crypto::v1::CryptoHpkeP256BaseOpenRequest>(
    );
    cleanup::<crypto_proto::generated::proto::reallyme::crypto::v1::CryptoHpkeP256BaseSealedResult>(
    );
    cleanup::<crypto_proto::generated::proto::reallyme::crypto::v1::CryptoHpkeP256BaseOpenResult>();
    cleanup::<crypto_proto::generated::proto::reallyme::crypto::v1::CryptoHpkeComponentCapability>(
    );
}
fn assert_registry<P, N>(native: &[N])
where
    P: Enumeration + 'static,
    N: TryFrom<u16, Error = CryptoError> + PartialEq + core::fmt::Debug,
{
    assert_eq!(
        P::values().len(),
        native.len().checked_add(1).expect("small registry")
    );
    for value in P::values() {
        if value.to_i32() == 0 {
            continue;
        }
        let number = u16::try_from(value.to_i32()).expect("registered component fits IANA field");
        assert!(native.contains(&N::try_from(number).expect("native component exists")));
    }
}

#[cfg(all(
    feature = "kem-dh-p256",
    feature = "kdf-hkdf-sha256",
    feature = "aead-aes128-gcm"
))]
mod runtime {
    use super::assert_unknown_wire;
    use buffa::{Message, MessageField};

    use crypto_hpke::{
        CryptoError, HpkeReceiverContext, HpkeSenderContext, HpkeSuite,
        HPKE_DHKEM_P256_HKDF_SHA256_AES128GCM,
    };
    use crypto_proto::generated::proto::reallyme::crypto::v1::{
        __buffa::oneof::crypto_algorithm_identifier::Algorithm, CryptoAlgorithmIdentifier,
        CryptoHpkePskReceiverSetupRequest, CryptoHpkePskReceiverSetupResult,
        CryptoHpkePskSenderSetupRequest, CryptoHpkePskSenderSetupResult,
        CryptoHpkeReceiverOpenRequest, CryptoHpkeReceiverOpenResult, CryptoHpkeSealRequest,
        CryptoHpkeSenderExportRequest, CryptoHpkeSenderSealRequest, HashAlgorithm,
        HpkeSuiteIdentifier,
    };
    use zeroize::ZeroizeOnDrop;
    const INFO: &[u8] = b"info\0\xff";
    const AAD: &[u8] = b"aad\0\xfe";
    const PSK_ID: &[u8] = b"psk-id\0\xfd";
    fn suite() -> HpkeSuite {
        HPKE_DHKEM_P256_HKDF_SHA256_AES128GCM
    }
    fn sender(public: &[u8]) -> CryptoHpkePskSenderSetupRequest {
        CryptoHpkePskSenderSetupRequest {
            suite: MessageField::some(HpkeSuiteIdentifier::try_from(suite()).expect("suite")),
            recipient_public_key: public.to_vec().into(),
            info: INFO.to_vec().into(),
            psk: vec![0x11; 32].into(),
            psk_id: PSK_ID.to_vec().into(),
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn exact_setup_content_and_sequence_remain_native_owned() {
        fn send<T: Send>() {}
        fn cleanup<T: ZeroizeOnDrop>() {}
        send::<HpkeSenderContext>();
        send::<HpkeReceiverContext>();
        cleanup::<HpkeSenderContext>();
        cleanup::<HpkeReceiverContext>();
        let key = crypto_hpke::derive_keypair(suite(), &[0x42; 32]).expect("recipient");
        let sender_wire = sender(&key.public_key);
        let inputs =
            crypto_hpke::HpkePskSenderSetupRequest::try_from(&sender_wire).expect("sender inputs");
        let returned = CryptoHpkePskSenderSetupRequest::try_from(&inputs).expect("wire request");
        assert_eq!(returned.info, INFO);
        assert_eq!(returned.psk_id, PSK_ID);
        assert!(core::ptr::eq(inputs.psk.as_slice(), &sender_wire.psk[..]));
        let mut setup = crypto_hpke::setup_sender_psk(&inputs).expect("sender setup");
        let public = CryptoHpkePskSenderSetupResult::try_from(&setup).expect("public result");
        assert_eq!(public.encapsulated_key, setup.encapsulated_key);
        let receiver_request = CryptoHpkePskReceiverSetupRequest {
            suite: MessageField::some(HpkeSuiteIdentifier::try_from(suite()).expect("suite")),
            encapsulated_key: setup.encapsulated_key.clone().into(),
            recipient_private_key: key.private_key().to_vec().into(),
            info: INFO.to_vec().into(),
            psk: vec![0x11; 32].into(),
            psk_id: PSK_ID.to_vec().into(),
        };
        let receiver_inputs = crypto_hpke::HpkePskReceiverSetupRequest::try_from(&receiver_request)
            .expect("receiver inputs");
        let mut receiver =
            crypto_hpke::setup_receiver_psk(&receiver_inputs).expect("receiver setup");
        assert!(CryptoHpkePskReceiverSetupResult::from(&receiver)
            .encode_to_vec()
            .is_empty());
        for plaintext in [b"first\0\xff".as_slice(), b"second\0\xfe".as_slice()] {
            let wire = CryptoHpkeSenderSealRequest {
                aad: AAD.to_vec().into(),
                plaintext: plaintext.to_vec().into(),
            };
            let request = crypto_hpke::proto_protocol::HpkeSenderSealRequest::try_from((
                &wire,
                &mut setup.context,
            ))
            .expect("sender content");
            assert!(core::ptr::eq(request.plaintext, &wire.plaintext[..]));
            let returned = CryptoHpkeSenderSealRequest::try_from(&request).expect("content wire");
            assert_eq!(returned.aad, AAD);
            assert_eq!(returned.plaintext, plaintext);
            let ciphertext = request.seal().expect("native sender seal");
            let allocation = ciphertext.as_ptr();
            let mut sealed = crypto_hpke::proto_protocol::sender_seal_public_result(ciphertext)
                .expect("public ciphertext result");
            assert_eq!(sealed.ciphertext.as_slice().as_ptr(), allocation);
            let wire = CryptoHpkeReceiverOpenRequest {
                aad: AAD.to_vec().into(),
                ciphertext: core::mem::take(&mut sealed.ciphertext),
            };
            let content = crypto_hpke::proto_protocol::HpkeReceiverOpenRequest::try_from((
                &wire,
                &mut receiver,
            ))
            .expect("receiver content");
            assert!(core::ptr::eq(content.ciphertext, &wire.ciphertext[..]));
            let opened = content.open().expect("native receiver open");
            assert_eq!(opened.plaintext.as_slice(), plaintext);
            let allocation = opened.plaintext.as_ptr();
            let result = CryptoHpkeReceiverOpenResult::try_from(opened).expect("clearing result");
            assert_eq!(result.plaintext.as_slice().as_ptr(), allocation);
            assert_eq!(result.plaintext, plaintext);
        }
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn setup_rejects_presence_keys_psk_and_unknown_modifiers() -> Result<(), buffa::DecodeError> {
        let key = crypto_hpke::derive_keypair(suite(), &[0x42; 32]).expect("recipient");
        let mut wire = sender(&key.public_key);
        wire.suite = MessageField::none();
        assert_eq!(
            crypto_hpke::HpkePskSenderSetupRequest::try_from(&wire).err(),
            Some(CryptoError::PRIMITIVE_INVALID_PARAMETER)
        );
        wire = sender(&key.public_key);
        wire.psk.resize(31, 0).expect("short fixture");
        assert_eq!(
            crypto_hpke::HpkePskSenderSetupRequest::try_from(&wire).err(),
            Some(CryptoError::PRIMITIVE_INVALID_PARAMETER)
        );
        wire = sender(&key.public_key);
        wire.psk_id.clear();
        assert_eq!(
            crypto_hpke::HpkePskSenderSetupRequest::try_from(&wire).err(),
            Some(CryptoError::PRIMITIVE_INVALID_PARAMETER)
        );
        wire = sender(&key.public_key);
        wire.recipient_public_key.clear();
        assert_eq!(
            crypto_hpke::HpkePskSenderSetupRequest::try_from(&wire).err(),
            Some(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY)
        );
        wire = sender(&key.public_key);
        assert_unknown_wire(&wire, &[0xa0, 0x06, 0x01]);
        let mut cleared = sender(&key.public_key);
        zeroize::Zeroize::zeroize(&mut cleared.psk);
        assert_eq!(
            crypto_hpke::HpkePskSenderSetupRequest::try_from(&cleared).err(),
            Some(CryptoError::PRIMITIVE_INVALID_PARAMETER)
        );
        Ok(())
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn existing_one_shot_and_export_dtos_preserve_suite_and_binary_context() {
        let key = crypto_hpke::derive_keypair(suite(), &[0x42; 32]).expect("recipient");
        let algorithm = || {
            MessageField::some(CryptoAlgorithmIdentifier {
                algorithm: Some(Algorithm::HpkeSuite(Box::new(
                    HpkeSuiteIdentifier::try_from(suite()).expect("suite"),
                ))),
            })
        };
        let wire = CryptoHpkeSealRequest {
            algorithm: algorithm(),
            recipient_public_key: key.public_key.clone().into(),
            info: INFO.to_vec().into(),
            aad: AAD.to_vec().into(),
            plaintext: vec![0, 0xff].into(),
        };
        let borrowed =
            crypto_hpke::HpkeSealRequest::try_from(&wire).expect("existing base request");
        assert!(core::ptr::eq(
            borrowed.recipient_public_key,
            &wire.recipient_public_key[..]
        ));
        assert!(core::ptr::eq(borrowed.info, &wire.info[..]));
        assert!(core::ptr::eq(borrowed.aad, &wire.aad[..]));
        assert!(core::ptr::eq(borrowed.plaintext, &wire.plaintext[..]));
        let returned = CryptoHpkeSealRequest::try_from(&borrowed).expect("wire parity");
        assert_eq!(returned.encode_to_vec(), wire.encode_to_vec());
        let wire = CryptoHpkeSenderExportRequest {
            algorithm: algorithm(),
            recipient_public_key: key.public_key.clone().into(),
            info: INFO.to_vec().into(),
            exporter_context: vec![0, 0xff, 1].into(),
            output_length: 32,
        };
        let borrowed =
            crypto_hpke::HpkeSenderExportRequest::try_from(&wire).expect("existing export request");
        assert!(core::ptr::eq(
            borrowed.recipient_public_key,
            &wire.recipient_public_key[..]
        ));
        assert!(core::ptr::eq(borrowed.info, &wire.info[..]));
        assert!(core::ptr::eq(
            borrowed.exporter_context,
            &wire.exporter_context[..]
        ));
        let returned = CryptoHpkeSenderExportRequest::try_from(&borrowed).expect("export parity");
        assert_eq!(returned.encode_to_vec(), wire.encode_to_vec());
        let wrong = CryptoHpkeSealRequest {
            algorithm: MessageField::some(CryptoAlgorithmIdentifier {
                algorithm: Some(Algorithm::Hash(
                    HashAlgorithm::HASH_ALGORITHM_SHA2_256.into(),
                )),
            }),
            recipient_public_key: key.public_key.clone().into(),
            info: Vec::new().into(),
            aad: Vec::new().into(),
            plaintext: Vec::new().into(),
        };
        assert_eq!(
            crypto_hpke::HpkeSealRequest::try_from(&wrong).err(),
            Some(CryptoError::PRIMITIVE_INVALID_PARAMETER)
        );
    }
}

#[cfg(all(
    feature = "kem-dh-p256",
    feature = "kdf-hkdf-sha256",
    feature = "aead-aes128-gcm"
))]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn mismatched_info_psk_identifier_aad_and_tampering_keep_authentication_failure() {
    use buffa::MessageField;

    use crypto_proto::generated::proto::reallyme::crypto::v1::{
        CryptoHpkePskReceiverSetupRequest, CryptoHpkePskSenderSetupRequest,
        CryptoHpkeReceiverOpenRequest, CryptoHpkeSenderSealRequest,
    };
    let suite = crypto_hpke::HPKE_DHKEM_P256_HKDF_SHA256_AES128GCM;
    let key = crypto_hpke::derive_keypair(suite, &[0x42; 32]).expect("recipient");
    for (receiver_info, receiver_id, receiver_aad, tamper) in [
        (
            b"wrong-info".as_slice(),
            b"psk\0\xff".as_slice(),
            b"aad\0\xfd".as_slice(),
            false,
        ),
        (
            b"info\0\xfe".as_slice(),
            b"wrong-id".as_slice(),
            b"aad\0\xfd".as_slice(),
            false,
        ),
        (
            b"info\0\xfe".as_slice(),
            b"psk\0\xff".as_slice(),
            b"wrong-aad".as_slice(),
            false,
        ),
        (
            b"info\0\xfe".as_slice(),
            b"psk\0\xff".as_slice(),
            b"aad\0\xfd".as_slice(),
            true,
        ),
    ] {
        let sender_wire = CryptoHpkePskSenderSetupRequest {
            suite: MessageField::some(HpkeSuiteIdentifier::try_from(suite).expect("suite")),
            recipient_public_key: key.public_key.clone().into(),
            info: b"info\0\xfe".to_vec().into(),
            psk: vec![0x11; 32].into(),
            psk_id: b"psk\0\xff".to_vec().into(),
        };
        let mut sender = crypto_hpke::setup_sender_psk(
            &crypto_hpke::HpkePskSenderSetupRequest::try_from(&sender_wire).expect("sender inputs"),
        )
        .expect("sender");
        let receiver_wire = CryptoHpkePskReceiverSetupRequest {
            suite: MessageField::some(HpkeSuiteIdentifier::try_from(suite).expect("suite")),
            encapsulated_key: sender.encapsulated_key.clone().into(),
            recipient_private_key: key.private_key().to_vec().into(),
            info: receiver_info.to_vec().into(),
            psk: vec![0x11; 32].into(),
            psk_id: receiver_id.to_vec().into(),
        };
        let mut receiver = crypto_hpke::setup_receiver_psk(
            &crypto_hpke::HpkePskReceiverSetupRequest::try_from(&receiver_wire)
                .expect("receiver inputs"),
        )
        .expect("receiver");
        let content = CryptoHpkeSenderSealRequest {
            aad: b"aad\0\xfd".to_vec().into(),
            plaintext: b"secret\0\xfc".to_vec().into(),
        };
        let mut ciphertext = crypto_hpke::proto_protocol::HpkeSenderSealRequest::try_from((
            &content,
            &mut sender.context,
        ))
        .expect("sender content")
        .seal()
        .expect("seal");
        if tamper {
            let byte = ciphertext.first_mut().expect("tag present");
            *byte ^= 1;
        }
        let content = CryptoHpkeReceiverOpenRequest {
            aad: receiver_aad.to_vec().into(),
            ciphertext: ciphertext.into(),
        };
        assert_eq!(
            crypto_hpke::proto_protocol::HpkeReceiverOpenRequest::try_from((
                &content,
                &mut receiver
            ))
            .expect("receiver content")
            .open()
            .err(),
            Some(CryptoError::PRIMITIVE_AUTHENTICATION_FAILED)
        );
    }
}

#[cfg(feature = "base-p256-aes128gcm")]
mod base {
    use super::CryptoError;
    use crypto_hpke::base_p256::{P256RecipientKey, INFO_MAX_LEN, PUBLIC_KEY_LEN};
    use crypto_hpke::proto_protocol::{
        p256_base_capabilities, P256BaseOpenInputs, P256BaseSealInputs,
    };
    use crypto_proto::generated::proto::reallyme::crypto::v1::{
        CryptoHpkeP256BaseOpenRequest, CryptoHpkeP256BaseOpenResult, CryptoHpkeP256BasePublicKey,
        CryptoHpkeP256BaseSealRequest, CryptoHpkeP256BaseSealedResult,
    };
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn fixed_profile_exposes_only_public_key_and_preserves_binary_info() {
        let recipient = P256RecipientKey::import(&[1; 32]).expect("native recipient owner");
        let public = CryptoHpkeP256BasePublicKey::try_from(&recipient).expect("public descriptor");
        assert_eq!(public.public_key, recipient.public_key());
        let caps = p256_base_capabilities().expect("compiled fixed profile");
        assert!(caps.empty_aad_only);
        assert!(!caps.private_key_exportable);
        assert_eq!(
            caps.public_key_length,
            u32::try_from(PUBLIC_KEY_LEN).expect("fixed bound")
        );
        let wire = CryptoHpkeP256BaseSealRequest {
            recipient_public_key: public.public_key.clone(),
            info: vec![0, 0xff, 0xc3, 0xa9].into(),
            plaintext: vec![0, 0xfe, 1].into(),
        };
        let sealed = P256BaseSealInputs::try_from(&wire)
            .expect("fixed content")
            .seal()
            .expect("fixed seal");
        let sealed = CryptoHpkeP256BaseSealedResult::try_from(&sealed).expect("public result");
        let mut open = CryptoHpkeP256BaseOpenRequest {
            encapsulated_key: sealed.encapsulated_key.clone(),
            info: wire.info.clone(),
            ciphertext: sealed.ciphertext.clone(),
        };
        let plaintext = P256BaseOpenInputs::try_from(&open)
            .expect("open content")
            .open(&recipient)
            .expect("borrow native owner");
        assert_eq!(plaintext.as_slice(), wire.plaintext.as_slice());
        let allocation = plaintext.as_slice().as_ptr();
        let result = CryptoHpkeP256BaseOpenResult::try_from(plaintext).expect("clearing result");
        assert_eq!(result.plaintext.as_slice().as_ptr(), allocation);
        assert_eq!(result.plaintext, wire.plaintext);
        assert!(open.info.push(0).is_ok());
        assert_eq!(
            P256BaseOpenInputs::try_from(&open)
                .expect("well-formed altered info")
                .open(&recipient)
                .err(),
            Some(CryptoError::PRIMITIVE_AUTHENTICATION_FAILED)
        );
    }
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn fixed_profile_rejects_bounds_and_malformed_input_before_copy() {
        let mut seal = CryptoHpkeP256BaseSealRequest {
            recipient_public_key: vec![0; PUBLIC_KEY_LEN].into(),
            info: Vec::new().into(),
            plaintext: Vec::new().into(),
        };
        assert_eq!(
            P256BaseSealInputs::try_from(&seal).err(),
            Some(CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY)
        );
        seal.info = vec![0; INFO_MAX_LEN.checked_add(1).expect("bounded info")].into();
        assert_eq!(
            P256BaseSealInputs::try_from(&seal).err(),
            Some(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)
        );
        let open = CryptoHpkeP256BaseOpenRequest {
            encapsulated_key: vec![0; PUBLIC_KEY_LEN].into(),
            info: Vec::new().into(),
            ciphertext: vec![0; 15].into(),
        };
        assert_eq!(
            P256BaseOpenInputs::try_from(&open).err(),
            Some(CryptoError::PRIMITIVE_MALFORMED_CIPHERTEXT)
        );
    }
}

#[cfg(all(
    feature = "kem-dh-p256",
    feature = "kdf-hkdf-sha256",
    feature = "aead-aes128-gcm"
))]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn remaining_existing_requests_preserve_every_field_and_reject_unknown_modifiers(
) -> Result<(), buffa::DecodeError> {
    use buffa::{Message, MessageField};

    use crypto_proto::generated::proto::reallyme::crypto::v1::{
        __buffa::oneof::crypto_algorithm_identifier::Algorithm, CryptoAlgorithmIdentifier,
        CryptoHpkeOpenRequest, CryptoHpkePskOpenRequest, CryptoHpkePskSealRequest,
        CryptoHpkeReceiverExportRequest, CryptoHpkeSealRequest, CryptoHpkeSenderSealRequest,
    };
    let suite = crypto_hpke::HPKE_DHKEM_P256_HKDF_SHA256_AES128GCM;
    let key = crypto_hpke::derive_keypair(suite, &[0x42; 32]).expect("recipient");
    let algorithm = || {
        MessageField::some(CryptoAlgorithmIdentifier {
            algorithm: Some(Algorithm::HpkeSuite(Box::new(
                HpkeSuiteIdentifier::try_from(suite).expect("suite"),
            ))),
        })
    };
    let open = CryptoHpkeOpenRequest {
        algorithm: algorithm(),
        recipient_secret_key: key.private_key().to_vec().into(),
        encapsulated_key: key.public_key.clone().into(),
        info: vec![0, 0xff].into(),
        aad: vec![0, 0xfe].into(),
        ciphertext: vec![0; 16].into(),
    };
    let borrowed = crypto_hpke::HpkeOpenRequest::try_from(&open).expect("open inputs");
    assert!(core::ptr::eq(
        borrowed.recipient_private_key,
        &open.recipient_secret_key[..]
    ));
    assert!(core::ptr::eq(
        borrowed.encapsulated_key,
        &open.encapsulated_key[..]
    ));
    assert!(core::ptr::eq(borrowed.info, &open.info[..]));
    assert!(core::ptr::eq(borrowed.aad, &open.aad[..]));
    assert!(core::ptr::eq(borrowed.ciphertext, &open.ciphertext[..]));
    assert_eq!(
        CryptoHpkeOpenRequest::try_from(&borrowed)
            .expect("open wire")
            .encode_to_vec(),
        open.encode_to_vec()
    );
    let psk_seal = CryptoHpkePskSealRequest {
        algorithm: algorithm(),
        recipient_public_key: key.public_key.clone().into(),
        info: vec![0, 0xff].into(),
        aad: vec![0, 0xfe].into(),
        plaintext: vec![0, 0xfd].into(),
        psk: vec![0x11; 32].into(),
        psk_id: vec![0, 0xfc].into(),
    };
    let borrowed = crypto_hpke::HpkePskSealRequest::try_from(&psk_seal).expect("PSK seal inputs");
    assert!(core::ptr::eq(
        borrowed.recipient_public_key,
        &psk_seal.recipient_public_key[..]
    ));
    assert!(core::ptr::eq(borrowed.info, &psk_seal.info[..]));
    assert!(core::ptr::eq(borrowed.aad, &psk_seal.aad[..]));
    assert!(core::ptr::eq(borrowed.plaintext, &psk_seal.plaintext[..]));
    assert!(core::ptr::eq(borrowed.psk, &psk_seal.psk[..]));
    assert!(core::ptr::eq(borrowed.psk_id, &psk_seal.psk_id[..]));
    assert_eq!(
        CryptoHpkePskSealRequest::try_from(&borrowed)
            .expect("PSK seal wire")
            .encode_to_vec(),
        psk_seal.encode_to_vec()
    );
    let psk_open = CryptoHpkePskOpenRequest {
        algorithm: algorithm(),
        recipient_secret_key: key.private_key().to_vec().into(),
        encapsulated_key: key.public_key.clone().into(),
        info: vec![0, 0xff].into(),
        aad: vec![0, 0xfe].into(),
        ciphertext: vec![0; 16].into(),
        psk: vec![0x11; 32].into(),
        psk_id: vec![0, 0xfc].into(),
    };
    let borrowed = crypto_hpke::HpkePskOpenRequest::try_from(&psk_open).expect("PSK open inputs");
    assert!(core::ptr::eq(
        borrowed.recipient_private_key,
        &psk_open.recipient_secret_key[..]
    ));
    assert!(core::ptr::eq(
        borrowed.encapsulated_key,
        &psk_open.encapsulated_key[..]
    ));
    assert!(core::ptr::eq(borrowed.info, &psk_open.info[..]));
    assert!(core::ptr::eq(borrowed.aad, &psk_open.aad[..]));
    assert!(core::ptr::eq(borrowed.ciphertext, &psk_open.ciphertext[..]));
    assert!(core::ptr::eq(borrowed.psk, &psk_open.psk[..]));
    assert!(core::ptr::eq(borrowed.psk_id, &psk_open.psk_id[..]));
    assert_eq!(
        CryptoHpkePskOpenRequest::try_from(&borrowed)
            .expect("PSK open wire")
            .encode_to_vec(),
        psk_open.encode_to_vec()
    );
    let export = CryptoHpkeReceiverExportRequest {
        algorithm: algorithm(),
        recipient_secret_key: key.private_key().to_vec().into(),
        encapsulated_key: key.public_key.clone().into(),
        info: vec![0, 0xff].into(),
        exporter_context: vec![0, 0xfe].into(),
        output_length: 32,
    };
    let borrowed =
        crypto_hpke::HpkeReceiverExportRequest::try_from(&export).expect("receiver export inputs");
    assert!(core::ptr::eq(
        borrowed.recipient_private_key,
        &export.recipient_secret_key[..]
    ));
    assert!(core::ptr::eq(
        borrowed.encapsulated_key,
        &export.encapsulated_key[..]
    ));
    assert!(core::ptr::eq(borrowed.info, &export.info[..]));
    assert!(core::ptr::eq(
        borrowed.exporter_context,
        &export.exporter_context[..]
    ));
    assert_eq!(
        CryptoHpkeReceiverExportRequest::try_from(&borrowed)
            .expect("receiver export wire")
            .encode_to_vec(),
        export.encode_to_vec()
    );
    let seal = CryptoHpkeSealRequest {
        algorithm: algorithm(),
        recipient_public_key: key.public_key.clone().into(),
        info: Vec::new().into(),
        aad: Vec::new().into(),
        plaintext: Vec::new().into(),
    };
    assert_unknown_wire(&seal, &[0xa0, 0x06, 0x01]);
    let content = CryptoHpkeSenderSealRequest {
        aad: Vec::new().into(),
        plaintext: Vec::new().into(),
    };
    assert_unknown_wire(&content, &[0xa0, 0x06, 0x01]);
    Ok(())
}

#[cfg(feature = "backend-native")]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_request_adapter_has_clearing_ownership() {
    use crypto_proto::generated::proto::reallyme::crypto::v1 as proto;
    fn clearing_message<T: buffa::sensitive::ZeroizeOnDrop>() {}
    clearing_message::<proto::CryptoHpkeSealRequest>();
    clearing_message::<proto::CryptoHpkeOpenRequest>();
    clearing_message::<proto::CryptoHpkePskSealRequest>();
    clearing_message::<proto::CryptoHpkePskOpenRequest>();
    clearing_message::<proto::CryptoHpkeSenderExportRequest>();
    clearing_message::<proto::CryptoHpkeReceiverExportRequest>();
    clearing_message::<proto::CryptoHpkePskSenderSetupRequest>();
    clearing_message::<proto::CryptoHpkePskReceiverSetupRequest>();
    clearing_message::<proto::CryptoHpkeSenderSealRequest>();
    clearing_message::<proto::CryptoHpkeReceiverOpenRequest>();
    clearing_message::<proto::CryptoHpkeP256BaseSealRequest>();
    clearing_message::<proto::CryptoHpkeP256BaseOpenRequest>();
}

fn assert_unknown_wire<M: crypto_proto::wire::WireMessage>(message: &M, modifier: &[u8]) {
    let mut wire = message.encode_to_vec();
    wire.extend_from_slice(modifier);
    assert!(matches!(crypto_proto::wire::decode_protobuf::<M>(&wire),
        Err(error) if error == crypto_proto::wire::CryptoWireError::malformed_protobuf()));
}
