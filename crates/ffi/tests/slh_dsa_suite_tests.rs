// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Suite selection must fail closed and preserve caller outputs on rejection.

#![allow(missing_docs, unsafe_code, clippy::expect_used)]

use crypto_core::{convert::signature_algorithm_to_proto, Algorithm};
use crypto_ffi::slh_dsa::{
    rm_crypto_slh_dsa_decode_public_key, rm_crypto_slh_dsa_derive_keypair,
    rm_crypto_slh_dsa_encode_public_key, rm_crypto_slh_dsa_generate_keypair,
    rm_crypto_slh_dsa_sign, rm_crypto_slh_dsa_verify,
};
use crypto_ffi::status::{CRYPTO_BUFFER_TOO_SMALL, CRYPTO_INVALID_KEY, CRYPTO_OK};
use zeroize::Zeroizing;

const SENTINEL: u8 = 0xa5;

#[test]
fn unknown_suites_reject_every_entry_point_without_writing_outputs() {
    let input = [0x11; 1];
    for suite in [-1, 0, 100, 1112, i32::MAX] {
        let mut public = [SENTINEL; 64];
        let mut secret = Zeroizing::new([SENTINEL; 128]);
        let mut signature = [SENTINEL; 64];
        // SAFETY: All inputs are initialized and live; each output is a
        // separate writable allocation covering its stated capacity.
        let statuses = unsafe {
            [
                rm_crypto_slh_dsa_encode_public_key(
                    suite,
                    input.as_ptr(),
                    input.len(),
                    public.as_mut_ptr(),
                    public.len(),
                ),
                rm_crypto_slh_dsa_decode_public_key(
                    suite,
                    input.as_ptr(),
                    input.len(),
                    public.as_mut_ptr(),
                    public.len(),
                ),
                rm_crypto_slh_dsa_generate_keypair(
                    suite,
                    public.as_mut_ptr(),
                    public.len(),
                    secret.as_mut_ptr(),
                    secret.len(),
                ),
                rm_crypto_slh_dsa_derive_keypair(
                    suite,
                    input.as_ptr(),
                    input.len(),
                    input.as_ptr(),
                    input.len(),
                    input.as_ptr(),
                    input.len(),
                    public.as_mut_ptr(),
                    public.len(),
                    secret.as_mut_ptr(),
                    secret.len(),
                ),
                rm_crypto_slh_dsa_sign(
                    suite,
                    input.as_ptr(),
                    input.len(),
                    input.as_ptr(),
                    input.len(),
                    signature.as_mut_ptr(),
                    signature.len(),
                ),
                rm_crypto_slh_dsa_verify(
                    suite,
                    input.as_ptr(),
                    input.len(),
                    input.as_ptr(),
                    input.len(),
                    input.as_ptr(),
                    input.len(),
                ),
            ]
        };
        // The raw signature ABI preserves its invalid-key status for unsupported suites.
        assert_eq!(statuses, [CRYPTO_INVALID_KEY; 6]);
        assert!(public.iter().all(|byte| *byte == SENTINEL));
        assert!(secret.iter().all(|byte| *byte == SENTINEL));
        assert!(signature.iter().all(|byte| *byte == SENTINEL));
    }
}

#[test]
fn wider_suites_reject_short_keypair_outputs_atomically() {
    for algorithm in [Algorithm::SlhDsaSha2_192f, Algorithm::SlhDsaShake256f] {
        let sizes = algorithm.slh_dsa_sizes().expect("SLH-DSA widths");
        let suite = signature_algorithm_to_proto(algorithm).expect("schema suite") as i32;
        let seed = Zeroizing::new(vec![0x11; sizes.seed]);
        let short_public = sizes
            .public_key
            .checked_sub(1)
            .expect("nonempty public key");
        let short_secret = sizes
            .secret_key
            .checked_sub(1)
            .expect("nonempty secret key");
        for (public_len, secret_len) in [
            (short_public, sizes.secret_key),
            (sizes.public_key, short_secret),
        ] {
            let mut public = vec![SENTINEL; sizes.public_key];
            let mut secret = Zeroizing::new(vec![SENTINEL; sizes.secret_key]);
            // SAFETY: The initialized seed is borrowed read-only. Both
            // outputs are independent allocations covering the stated lengths.
            let status = unsafe {
                rm_crypto_slh_dsa_derive_keypair(
                    suite,
                    seed.as_ptr(),
                    seed.len(),
                    seed.as_ptr(),
                    seed.len(),
                    seed.as_ptr(),
                    seed.len(),
                    public.as_mut_ptr(),
                    public_len,
                    secret.as_mut_ptr(),
                    secret_len,
                )
            };
            assert_eq!(status, CRYPTO_BUFFER_TOO_SMALL);
            assert!(public.iter().all(|byte| *byte == SENTINEL));
            assert!(secret.iter().all(|byte| *byte == SENTINEL));
        }
    }
}

#[test]
fn raw_public_keys_use_the_selected_width_and_preserve_outputs_on_failure() {
    for (algorithm, width) in [
        (Algorithm::SlhDsaSha2_128s, 32),
        (Algorithm::SlhDsaSha2_192f, 48),
        (Algorithm::SlhDsaShake256f, 64),
    ] {
        let suite = signature_algorithm_to_proto(algorithm).expect("schema suite") as i32;
        let input = [0x42; 64];
        for call in [
            rm_crypto_slh_dsa_encode_public_key,
            rm_crypto_slh_dsa_decode_public_key,
        ] {
            for (length, expected) in [(width, CRYPTO_OK), (1, CRYPTO_INVALID_KEY)] {
                let mut output = [SENTINEL; 64];
                // SAFETY: The initialized input and exclusive output are distinct
                // live arrays, each covering the length passed to this call.
                let result = unsafe {
                    call(
                        suite,
                        input.as_ptr(),
                        length,
                        output.as_mut_ptr(),
                        output.len(),
                    )
                };
                assert_eq!(result, expected);
                let written = if expected == CRYPTO_OK { width } else { 0 };
                assert_eq!(output[..written], input[..written]);
                assert!(output[written..].iter().all(|byte| *byte == SENTINEL));
            }
        }
    }
}
