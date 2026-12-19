// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use js_sys::{Object, Uint8Array};
use wasm_bindgen::JsValue;
use zeroize::{Zeroize, Zeroizing};

use crate::map_error::provider_failure;
use crate::set_bytes::set_bytes;

pub(super) fn keypair_to_js(
    public_key: Vec<u8>,
    mut secret_key: Zeroizing<Vec<u8>>,
    public_key_len: usize,
    secret_key_len: usize,
) -> Result<JsValue, JsValue> {
    if public_key.len() != public_key_len || secret_key.len() != secret_key_len {
        return Err(provider_failure());
    }
    let object = Object::new();
    set_bytes(&object, "publicKey", &public_key)?;
    set_bytes(&object, "secretKey", &secret_key)?;
    secret_key.zeroize();
    Ok(object.into())
}

pub(super) fn encapsulation_to_js(
    ciphertext: Vec<u8>,
    mut shared_secret: Zeroizing<Vec<u8>>,
    ciphertext_len: usize,
    shared_secret_len: usize,
) -> Result<JsValue, JsValue> {
    if ciphertext.len() != ciphertext_len || shared_secret.len() != shared_secret_len {
        return Err(provider_failure());
    }
    let object = Object::new();
    set_bytes(&object, "ciphertext", &ciphertext)?;
    set_bytes(&object, "sharedSecret", &shared_secret)?;
    shared_secret.zeroize();
    Ok(object.into())
}

pub(super) fn decapsulation_to_js(
    mut shared_secret: Zeroizing<Vec<u8>>,
    shared_secret_len: usize,
) -> Result<Uint8Array, JsValue> {
    if shared_secret.len() != shared_secret_len {
        return Err(provider_failure());
    }
    let output = Uint8Array::from(shared_secret.as_slice());
    shared_secret.zeroize();
    Ok(output)
}
