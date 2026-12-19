// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(any(feature = "native", feature = "wasm"))]
#![allow(missing_docs)]

use crypto_core::CryptoError;
use zeroize::Zeroizing;

// Keep the public function's canonical fallible type visible to both test lanes.
type Generation = fn() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError>;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[allow(clippy::expect_used)]
fn fallible_generator_returns_a_usable_keypair() {
    let generate: Generation = crypto_secp256k1::try_generate_secp256k1_keypair;
    let (public, secret) = generate().expect("configured OS entropy");
    assert_eq!(public.len(), 33);
    assert_eq!(secret.len(), 32);
    let signature =
        crypto_secp256k1::sign_secp256k1(&secret, b"typed entropy boundary").expect("signature");
    crypto_secp256k1::verify_secp256k1(&signature, b"typed entropy boundary", &public)
        .expect("verification");
}
