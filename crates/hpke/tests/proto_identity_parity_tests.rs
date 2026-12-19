// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Registry identity parity is separate from executable provider support.

#![cfg(feature = "proto")]
#![allow(missing_docs)]
#![allow(clippy::expect_used)]

use buffa::{EnumValue, Enumeration};
use crypto_hpke::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    HpkeAeadId, HpkeKdfId, HpkeKemId, HpkeSuiteIdentifier,
};

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_registered_generated_component_combination_round_trips() {
    for kem in HpkeKemId::values() {
        for kdf in HpkeKdfId::values() {
            for aead in HpkeAeadId::values() {
                let value = HpkeSuiteIdentifier {
                    kem: (*kem).into(),
                    kdf: (*kdf).into(),
                    aead: (*aead).into(),
                };
                let converted = crypto_hpke::HpkeSuite::try_from(&value);
                if kem.to_i32() == 0 || kdf.to_i32() == 0 || aead.to_i32() == 0 {
                    assert_eq!(converted, Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM));
                } else {
                    let native = converted
                        .expect("registered identity converts without selecting a backend");
                    assert_eq!(i32::from(native.kem_id()), kem.to_i32());
                    assert_eq!(i32::from(native.kdf_id()), kdf.to_i32());
                    assert_eq!(i32::from(native.aead_id()), aead.to_i32());
                    assert_eq!(HpkeSuiteIdentifier::try_from(native), Ok(value));
                }
            }
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unknown_negative_and_out_of_range_components_are_rejected() {
    for unknown in [i32::MIN, -1, 65_536, i32::MAX] {
        let mut kem = base_profile();
        kem.kem = EnumValue::from(unknown);
        let mut kdf = base_profile();
        kdf.kdf = EnumValue::from(unknown);
        let mut aead = base_profile();
        aead.aead = EnumValue::from(unknown);
        for invalid in [kem, kdf, aead] {
            assert_eq!(
                crypto_hpke::HpkeSuite::try_from(&invalid),
                Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unknown_suite_fields_do_not_become_ignored_policy() -> Result<(), CryptoError> {
    let suite = base_profile();
    assert_unknown_wire(&suite, &[0xa0, 0x06, 0x01]);
    Ok(())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn base_p256_profile_is_the_existing_exact_registry_triple() {
    assert_eq!(
        crypto_hpke::HpkeSuite::try_from(&base_profile()),
        Ok(crypto_hpke::HPKE_DHKEM_P256_HKDF_SHA256_AES128GCM),
    );
}

fn base_profile() -> HpkeSuiteIdentifier {
    HpkeSuiteIdentifier {
        kem: HpkeKemId::HPKE_KEM_ID_DHKEM_P256_HKDF_SHA256.into(),
        kdf: HpkeKdfId::HPKE_KDF_ID_HKDF_SHA256.into(),
        aead: HpkeAeadId::HPKE_AEAD_ID_AES_128_GCM.into(),
    }
}

fn assert_unknown_wire<M: crypto_proto::wire::WireMessage>(message: &M, modifier: &[u8]) {
    let mut wire = message.encode_to_vec();
    wire.extend_from_slice(modifier);
    assert!(matches!(crypto_proto::wire::decode_protobuf::<M>(&wire),
        Err(error) if error == crypto_proto::wire::CryptoWireError::malformed_protobuf()));
}
