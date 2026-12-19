// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! RSA C selectors and protobuf identities occupy distinct number spaces.

#![allow(missing_docs)]
use crypto_rsa::{RsaHash, RsaPublicKeyDerEncoding};

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn rsa_hash_ffi_ids_and_unknown_rejection_are_unchanged() {
    for (hash, id, wire) in [
        (RsaHash::Sha1, 1, 100),
        (RsaHash::Sha256, 2, 200),
        (RsaHash::Sha384, 3, 210),
        (RsaHash::Sha512, 4, 220),
    ] {
        assert_eq!(hash as i32, wire);
        assert_eq!(hash.ffi_id(), id);
        assert_eq!(RsaHash::from_ffi_id(id), Some(hash));
    }
    for id in [0, 5, 100, 200, 210, 220, u32::MAX] {
        assert_eq!(RsaHash::from_ffi_id(id), None);
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn rsa_der_ffi_ids_and_unknown_rejection_are_unchanged() {
    for (encoding, id) in [
        (RsaPublicKeyDerEncoding::Pkcs1, 1),
        (RsaPublicKeyDerEncoding::Spki, 2),
    ] {
        assert_eq!(encoding.ffi_id(), id);
        assert_eq!(RsaPublicKeyDerEncoding::from_ffi_id(id), Some(encoding));
    }
    for id in [0, 3, u32::MAX] {
        assert_eq!(RsaPublicKeyDerEncoding::from_ffi_id(id), None);
    }
}
