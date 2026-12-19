// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_core::{convert::slh_dsa_algorithm_from_proto, Algorithm};
use crypto_runtime::operations::signature;
use js_sys::{Object, Uint8Array};
use wasm_bindgen::prelude::wasm_bindgen;
use wasm_bindgen::JsValue;
use zeroize::Zeroizing;

use crate::map_error::{map_crypto_error, provider_failure, unsupported_algorithm};
use crate::set_bytes::set_bytes;
use crate::validate_bytes::{copy_bounded, copy_exact, MAX_WASM_INPUT_LENGTH};

include!("gen/slh_dsa.rs");

fn parse_suite(suite: &JsValue) -> Result<Algorithm, JsValue> {
    let id = crate::validate_number::exact_u32(suite)
        .and_then(|value| i32::try_from(value).ok())
        .ok_or_else(unsupported_algorithm)?;
    slh_dsa_algorithm_from_proto(id).map_err(|_| unsupported_algorithm())
}

fn keypair_to_js(
    algorithm: Algorithm,
    key_pair: signature::SignatureKeyPair,
) -> Result<JsValue, JsValue> {
    let sizes = algorithm
        .slh_dsa_sizes()
        .ok_or_else(unsupported_algorithm)?;
    if key_pair.public_key.len() != sizes.public_key
        || key_pair.secret_key.len() != sizes.secret_key
    {
        return Err(provider_failure());
    }
    let object = Object::new();
    set_bytes(&object, "publicKey", &key_pair.public_key)?;
    set_bytes(&object, "secretKey", &key_pair.secret_key)?;
    Ok(object.into())
}

fn generate(algorithm: Algorithm) -> Result<JsValue, JsValue> {
    keypair_to_js(
        algorithm,
        signature::generate_key_pair(algorithm).map_err(map_crypto_error)?,
    )
}

fn derive_keypair(
    algorithm: Algorithm,
    sk_seed: &Uint8Array,
    sk_prf: &Uint8Array,
    pk_seed: &Uint8Array,
) -> Result<JsValue, JsValue> {
    let sizes = algorithm
        .slh_dsa_sizes()
        .ok_or_else(unsupported_algorithm)?;
    let sk_seed = Zeroizing::new(copy_exact(sk_seed, sizes.seed)?);
    let sk_prf = Zeroizing::new(copy_exact(sk_prf, sizes.seed)?);
    let pk_seed = Zeroizing::new(copy_exact(pk_seed, sizes.seed)?);
    let capacity = sizes
        .seed
        .checked_mul(crypto_core::contract_constants::slh_dsa::SLH_DSA_KEYGEN_SEED_PART_COUNT)
        .ok_or_else(provider_failure)?;
    let mut seeds = Zeroizing::new(Vec::with_capacity(capacity));
    seeds.extend_from_slice(&sk_seed);
    seeds.extend_from_slice(&sk_prf);
    seeds.extend_from_slice(&pk_seed);
    keypair_to_js(
        algorithm,
        signature::derive_key_pair(algorithm, &seeds).map_err(map_crypto_error)?,
    )
}

fn sign_message(
    algorithm: Algorithm,
    secret_key: &Uint8Array,
    message: &Uint8Array,
) -> Result<Uint8Array, JsValue> {
    let sizes = algorithm
        .slh_dsa_sizes()
        .ok_or_else(unsupported_algorithm)?;
    let secret_key = Zeroizing::new(copy_exact(secret_key, sizes.secret_key)?);
    let message = Zeroizing::new(copy_bounded(message, MAX_WASM_INPUT_LENGTH)?);
    let output = signature::sign(algorithm, &secret_key, &message).map_err(map_crypto_error)?;
    if output.len() != sizes.signature {
        return Err(provider_failure());
    }
    Ok(Uint8Array::from(output.as_slice()))
}

fn verify_signature(
    algorithm: Algorithm,
    public_key: &Uint8Array,
    message: &Uint8Array,
    signature: &Uint8Array,
) -> Result<(), JsValue> {
    let sizes = algorithm
        .slh_dsa_sizes()
        .ok_or_else(unsupported_algorithm)?;
    let public_key = copy_exact(public_key, sizes.public_key)?;
    let signature = copy_exact(signature, sizes.signature)?;
    let message = Zeroizing::new(copy_bounded(message, MAX_WASM_INPUT_LENGTH)?);
    crypto_runtime::operations::signature::verify(algorithm, &public_key, &message, &signature)
        .map_err(map_crypto_error)
}
