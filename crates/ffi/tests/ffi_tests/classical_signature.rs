// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn ed25519_decode_rejects_overlap_before_key_validation() {
    const WIDTH: usize = ed25519::ED25519_PUBLIC_KEY_LEN;
    // The fuzz harness zero-pads short inputs before exercising in-place decoding.
    let mut malformed = [0_u8; WIDTH];
    malformed[0] = 0x0a;
    let mut valid = [0x66_u8; WIDTH];
    valid[0] = 0x58; // Compressed Ed25519 base point.

    for (key, expected) in [(malformed, status::CRYPTO_INVALID_KEY), (valid, status::CRYPTO_OK)] {
        let mut storage = [0_u8; WIDTH * 2];
        storage[..WIDTH].copy_from_slice(&key);
        let original = storage;
        for offset in [0, 1, WIDTH - 1, WIDTH] {
            let ptr = storage.as_mut_ptr();
            // SAFETY: Both ranges are initialized and in bounds in the same live allocation.
            // The ABI must reject overlap before borrowing the input or writing the output.
            let result = unsafe {
                ed25519::rm_crypto_ed25519_decode_public_key(ptr, WIDTH, ptr.add(offset), WIDTH)
            };
            if offset == WIDTH {
                assert_eq!(result, expected);
            } else {
                assert_eq!(result, status::CRYPTO_INVALID_ARGUMENT);
                assert_eq!(storage, original);
            }
        }
    }
}

#[test]
fn ed25519_ffi_covers_keygen_sign_verify_and_encoding() {
    let message = b"ed25519 ffi";
    let mut public = [0u8; ed25519::ED25519_PUBLIC_KEY_LEN];
    let mut secret = [0u8; ed25519::ED25519_SECRET_KEY_LEN];

    let key_status = unsafe {
        ed25519::rm_crypto_ed25519_generate_keypair(
            public.as_mut_ptr(),
            public.len(),
            secret.as_mut_ptr(),
            secret.len(),
        )
    };
    assert_eq!(key_status, status::CRYPTO_OK);

    let mut signature = [0u8; ed25519::ED25519_SIGNATURE_LEN];
    let sign_status = unsafe {
        ed25519::rm_crypto_ed25519_sign(
            secret.as_ptr(),
            secret.len(),
            message.as_ptr(),
            message.len(),
            signature.as_mut_ptr(),
            signature.len(),
        )
    };
    assert_eq!(sign_status, status::CRYPTO_OK);
    let verify_status = unsafe {
        ed25519::rm_crypto_ed25519_verify(
            public.as_ptr(),
            public.len(),
            message.as_ptr(),
            message.len(),
            signature.as_ptr(),
            signature.len(),
        )
    };
    assert_eq!(verify_status, status::CRYPTO_OK);

    let mut expanded = [0u8; ed25519::ED25519_SIGNATURE_LEN];
    expanded[..ed25519::ED25519_SECRET_KEY_LEN].copy_from_slice(&secret);
    expanded[ed25519::ED25519_SECRET_KEY_LEN..].copy_from_slice(&public);
    let expanded_status = unsafe {
        ed25519::rm_crypto_ed25519_sign(
            expanded.as_ptr(),
            expanded.len(),
            message.as_ptr(),
            message.len(),
            signature.as_mut_ptr(),
            signature.len(),
        )
    };
    assert_eq!(expanded_status, status::CRYPTO_INVALID_KEY);

    let mut encoded = [0u8; ed25519::ED25519_PUBLIC_KEY_LEN];
    let encode_status = unsafe {
        ed25519::rm_crypto_ed25519_encode_public_key(
            public.as_ptr(),
            public.len(),
            encoded.as_mut_ptr(),
            encoded.len(),
        )
    };
    assert_eq!(encode_status, status::CRYPTO_OK);
    assert_eq!(encoded, public);

    let mut decoded = [0u8; ed25519::ED25519_PUBLIC_KEY_LEN];
    let decode_status = unsafe {
        ed25519::rm_crypto_ed25519_decode_public_key(
            encoded.as_ptr(),
            encoded.len(),
            decoded.as_mut_ptr(),
            decoded.len(),
        )
    };
    assert_eq!(decode_status, status::CRYPTO_OK);
    assert_eq!(decoded, public);

    let mut identity = [0_u8; ed25519::ED25519_PUBLIC_KEY_LEN];
    identity[0] = 1;
    let mut aliased_identity = [0xff_u8; ed25519::ED25519_PUBLIC_KEY_LEN];
    aliased_identity[0] = 0xee;
    aliased_identity[31] = 0x7f;
    for invalid in [identity, aliased_identity, [0_u8; ed25519::ED25519_PUBLIC_KEY_LEN]] {
        let status = unsafe {
            ed25519::rm_crypto_ed25519_decode_public_key(
                invalid.as_ptr(),
                invalid.len(),
                decoded.as_mut_ptr(),
                decoded.len(),
            )
        };
        assert_eq!(status, status::CRYPTO_INVALID_KEY);
    }
}

#[test]
fn p256_ffi_covers_keygen_sign_verify_and_sec1_encoding() {
    let message = b"p256 ffi";
    let mut public = [0u8; p256::P256_PUBLIC_KEY_COMPRESSED_LEN];
    let mut secret = [0u8; p256::P256_SECRET_KEY_LEN];
    let mut peer_public = [0u8; p256::P256_PUBLIC_KEY_COMPRESSED_LEN];
    let mut peer_secret = [0u8; p256::P256_SECRET_KEY_LEN];
    let key_status = unsafe {
        p256::rm_crypto_p256_generate_keypair(
            public.as_mut_ptr(),
            public.len(),
            secret.as_mut_ptr(),
            secret.len(),
        )
    };
    assert_eq!(key_status, status::CRYPTO_OK);

    let peer_key_status = unsafe {
        p256::rm_crypto_p256_generate_keypair(
            peer_public.as_mut_ptr(),
            peer_public.len(),
            peer_secret.as_mut_ptr(),
            peer_secret.len(),
        )
    };
    assert_eq!(peer_key_status, status::CRYPTO_OK);

    let mut signature = [0u8; p256::P256_SIGNATURE_DER_MAX_LEN];
    let mut signature_len = 0usize;
    let sign_status = unsafe {
        p256::rm_crypto_p256_sign_der_prehash(
            secret.as_ptr(),
            secret.len(),
            message.as_ptr(),
            message.len(),
            signature.as_mut_ptr(),
            signature.len(),
            &mut signature_len,
        )
    };
    assert_eq!(sign_status, status::CRYPTO_OK);
    assert!(signature_len > 0);
    let verify_status = unsafe {
        p256::rm_crypto_p256_verify_der_prehash(
            signature.as_ptr(),
            signature_len,
            message.as_ptr(),
            message.len(),
            public.as_ptr(),
            public.len(),
        )
    };
    assert_eq!(verify_status, status::CRYPTO_OK);

    let mut shared_one = [0u8; p256::P256_SHARED_SECRET_LEN];
    let mut shared_two = [0u8; p256::P256_SHARED_SECRET_LEN];
    let derive_one_status = unsafe {
        p256::rm_crypto_p256_derive_shared_secret(
            secret.as_ptr(),
            secret.len(),
            peer_public.as_ptr(),
            peer_public.len(),
            shared_one.as_mut_ptr(),
            shared_one.len(),
        )
    };
    let derive_two_status = unsafe {
        p256::rm_crypto_p256_derive_shared_secret(
            peer_secret.as_ptr(),
            peer_secret.len(),
            public.as_ptr(),
            public.len(),
            shared_two.as_mut_ptr(),
            shared_two.len(),
        )
    };
    assert_eq!(derive_one_status, status::CRYPTO_OK);
    assert_eq!(derive_two_status, status::CRYPTO_OK);
    assert_eq!(shared_one, shared_two);
    assert_ne!(shared_one, [0u8; p256::P256_SHARED_SECRET_LEN]);

    let mut uncompressed = [0u8; p256::P256_PUBLIC_KEY_UNCOMPRESSED_LEN];
    let decompress_status = unsafe {
        p256::rm_crypto_p256_decompress_public_key(
            public.as_ptr(),
            public.len(),
            uncompressed.as_mut_ptr(),
            uncompressed.len(),
        )
    };
    assert_eq!(decompress_status, status::CRYPTO_OK);

    let mut recompressed = [0u8; p256::P256_PUBLIC_KEY_COMPRESSED_LEN];
    let compress_status = unsafe {
        p256::rm_crypto_p256_compress_public_key(
            uncompressed.as_ptr(),
            uncompressed.len(),
            recompressed.as_mut_ptr(),
            recompressed.len(),
        )
    };
    assert_eq!(compress_status, status::CRYPTO_OK);
    assert_eq!(recompressed, public);
}

#[test]
fn p256_ffi_normalizes_canonical_high_s_signatures() {
    let high_s = hex_literal::hex!(
        "304502206e3038666f0655a681c1636c9191509227335c61527ff220426809a695e07ed7\
         022100a37377a349087a2446d5839c0db705caf20b9e42edc4b819892e4bbe866754c6"
    );
    let expected = hex_literal::hex!(
        "304402206e3038666f0655a681c1636c9191509227335c61527ff220426809a695e07ed7\
         02205c8c885bb6f785dcb92a7c63f248fa34cadb5c6ab952e66b6a8b7f0475fbd08b"
    );
    let mut normalized = [0u8; p256::P256_SIGNATURE_DER_MAX_LEN];
    let mut normalized_len = 0usize;

    let status = unsafe {
        p256::rm_crypto_p256_normalize_ecdsa_der_low_s(
            high_s.as_ptr(),
            high_s.len(),
            normalized.as_mut_ptr(),
            normalized.len(),
            &mut normalized_len,
        )
    };
    assert_eq!(status, status::CRYPTO_OK);
    assert_eq!(&normalized[..normalized_len], expected.as_slice());

    let mut idempotent = [0u8; p256::P256_SIGNATURE_DER_MAX_LEN];
    let mut idempotent_len = 0usize;
    let status = unsafe {
        p256::rm_crypto_p256_normalize_ecdsa_der_low_s(
            normalized.as_ptr(),
            normalized_len,
            idempotent.as_mut_ptr(),
            idempotent.len(),
            &mut idempotent_len,
        )
    };
    assert_eq!(status, status::CRYPTO_OK);
    assert_eq!(&idempotent[..idempotent_len], expected.as_slice());

    let high_jose = hex_literal::hex!(
        "6e3038666f0655a681c1636c9191509227335c61527ff220426809a695e07ed7\
         a37377a349087a2446d5839c0db705caf20b9e42edc4b819892e4bbe866754c6"
    );
    let expected_jose = hex_literal::hex!(
        "6e3038666f0655a681c1636c9191509227335c61527ff220426809a695e07ed7\
         5c8c885bb6f785dcb92a7c63f248fa34cadb5c6ab952e66b6a8b7f0475fbd08b"
    );
    let mut normalized_jose = [0u8; p256::P256_SIGNATURE_JOSE_LEN];
    let status = unsafe {
        p256::rm_crypto_p256_normalize_ecdsa_jose_low_s(
            high_jose.as_ptr(),
            high_jose.len(),
            normalized_jose.as_mut_ptr(),
            normalized_jose.len(),
        )
    };
    assert_eq!(status, status::CRYPTO_OK);
    assert_eq!(normalized_jose, expected_jose);
}

#[test]
fn p256_ffi_normalization_rejects_invalid_boundaries() {
    let malformed = [0x30u8, 0x03, 0x02, 0x01, 0x01];
    let mut output = [0u8; p256::P256_SIGNATURE_DER_MAX_LEN];
    let mut output_len = 0usize;

    let invalid_status = unsafe {
        p256::rm_crypto_p256_normalize_ecdsa_der_low_s(
            malformed.as_ptr(),
            malformed.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut output_len,
        )
    };
    assert_eq!(invalid_status, status::CRYPTO_INVALID_SIGNATURE);

    let valid = hex_literal::hex!("3006020101020102");
    let too_small_status = unsafe {
        p256::rm_crypto_p256_normalize_ecdsa_der_low_s(
            valid.as_ptr(),
            valid.len(),
            output.as_mut_ptr(),
            valid.len() - 1,
            &mut output_len,
        )
    };
    assert_eq!(too_small_status, status::CRYPTO_BUFFER_TOO_SMALL);

    let null_length_status = unsafe {
        p256::rm_crypto_p256_normalize_ecdsa_der_low_s(
            valid.as_ptr(),
            valid.len(),
            output.as_mut_ptr(),
            output.len(),
            core::ptr::null_mut(),
        )
    };
    assert_eq!(null_length_status, status::CRYPTO_INVALID_ARGUMENT);

    let aliased_status = unsafe {
        p256::rm_crypto_p256_normalize_ecdsa_der_low_s(
            output.as_ptr(),
            valid.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut output_len,
        )
    };
    assert_eq!(aliased_status, status::CRYPTO_INVALID_ARGUMENT);

    let invalid_jose_status = unsafe {
        p256::rm_crypto_p256_normalize_ecdsa_jose_low_s(
            valid.as_ptr(),
            valid.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    };
    assert_eq!(invalid_jose_status, status::CRYPTO_INVALID_SIGNATURE);

    let zero_jose = [0u8; p256::P256_SIGNATURE_JOSE_LEN];
    let invalid_zero_status = unsafe {
        p256::rm_crypto_p256_normalize_ecdsa_jose_low_s(
            zero_jose.as_ptr(),
            zero_jose.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    };
    assert_eq!(invalid_zero_status, status::CRYPTO_INVALID_SIGNATURE);

    let order_jose = hex_literal::hex!(
        "0000000000000000000000000000000000000000000000000000000000000001\
         ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
    );
    let invalid_order_status = unsafe {
        p256::rm_crypto_p256_normalize_ecdsa_jose_low_s(
            order_jose.as_ptr(),
            order_jose.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    };
    assert_eq!(invalid_order_status, status::CRYPTO_INVALID_SIGNATURE);
}

#[test]
fn p384_ffi_covers_keygen_sign_verify_and_sec1_encoding() {
    let message = b"p384 ffi";
    let mut public = [0u8; p384::P384_PUBLIC_KEY_COMPRESSED_LEN];
    let mut secret = [0u8; p384::P384_SECRET_KEY_LEN];
    let mut peer_public = [0u8; p384::P384_PUBLIC_KEY_COMPRESSED_LEN];
    let mut peer_secret = [0u8; p384::P384_SECRET_KEY_LEN];
    let key_status = unsafe {
        p384::rm_crypto_p384_generate_keypair(
            public.as_mut_ptr(),
            public.len(),
            secret.as_mut_ptr(),
            secret.len(),
        )
    };
    assert_eq!(key_status, status::CRYPTO_OK);

    let peer_key_status = unsafe {
        p384::rm_crypto_p384_generate_keypair(
            peer_public.as_mut_ptr(),
            peer_public.len(),
            peer_secret.as_mut_ptr(),
            peer_secret.len(),
        )
    };
    assert_eq!(peer_key_status, status::CRYPTO_OK);

    let mut signature = [0u8; p384::P384_SIGNATURE_DER_MAX_LEN];
    let mut signature_len = 0usize;
    let sign_status = unsafe {
        p384::rm_crypto_p384_sign_der_prehash(
            secret.as_ptr(),
            secret.len(),
            message.as_ptr(),
            message.len(),
            signature.as_mut_ptr(),
            signature.len(),
            &mut signature_len,
        )
    };
    assert_eq!(sign_status, status::CRYPTO_OK);
    assert!(signature_len > 0);
    let verify_status = unsafe {
        p384::rm_crypto_p384_verify_der_prehash(
            signature.as_ptr(),
            signature_len,
            message.as_ptr(),
            message.len(),
            public.as_ptr(),
            public.len(),
        )
    };
    assert_eq!(verify_status, status::CRYPTO_OK);

    let mut shared_one = [0u8; p384::P384_SHARED_SECRET_LEN];
    let mut shared_two = [0u8; p384::P384_SHARED_SECRET_LEN];
    let derive_one_status = unsafe {
        p384::rm_crypto_p384_derive_shared_secret(
            secret.as_ptr(),
            secret.len(),
            peer_public.as_ptr(),
            peer_public.len(),
            shared_one.as_mut_ptr(),
            shared_one.len(),
        )
    };
    let derive_two_status = unsafe {
        p384::rm_crypto_p384_derive_shared_secret(
            peer_secret.as_ptr(),
            peer_secret.len(),
            public.as_ptr(),
            public.len(),
            shared_two.as_mut_ptr(),
            shared_two.len(),
        )
    };
    assert_eq!(derive_one_status, status::CRYPTO_OK);
    assert_eq!(derive_two_status, status::CRYPTO_OK);
    assert_eq!(shared_one, shared_two);
    assert_ne!(shared_one, [0u8; p384::P384_SHARED_SECRET_LEN]);

    let mut uncompressed = [0u8; p384::P384_PUBLIC_KEY_UNCOMPRESSED_LEN];
    let decompress_status = unsafe {
        p384::rm_crypto_p384_decompress_public_key(
            public.as_ptr(),
            public.len(),
            uncompressed.as_mut_ptr(),
            uncompressed.len(),
        )
    };
    assert_eq!(decompress_status, status::CRYPTO_OK);

    let mut recompressed = [0u8; p384::P384_PUBLIC_KEY_COMPRESSED_LEN];
    let compress_status = unsafe {
        p384::rm_crypto_p384_compress_public_key(
            uncompressed.as_ptr(),
            uncompressed.len(),
            recompressed.as_mut_ptr(),
            recompressed.len(),
        )
    };
    assert_eq!(compress_status, status::CRYPTO_OK);
    assert_eq!(recompressed, public);
}

#[test]
fn p521_ffi_covers_keygen_sign_verify_and_sec1_encoding() {
    let message = b"p521 ffi";
    let mut public = [0u8; p521::P521_PUBLIC_KEY_COMPRESSED_LEN];
    let mut secret = [0u8; p521::P521_SECRET_KEY_LEN];
    let mut peer_public = [0u8; p521::P521_PUBLIC_KEY_COMPRESSED_LEN];
    let mut peer_secret = [0u8; p521::P521_SECRET_KEY_LEN];
    let key_status = unsafe {
        p521::rm_crypto_p521_generate_keypair(
            public.as_mut_ptr(),
            public.len(),
            secret.as_mut_ptr(),
            secret.len(),
        )
    };
    assert_eq!(key_status, status::CRYPTO_OK);

    let peer_key_status = unsafe {
        p521::rm_crypto_p521_generate_keypair(
            peer_public.as_mut_ptr(),
            peer_public.len(),
            peer_secret.as_mut_ptr(),
            peer_secret.len(),
        )
    };
    assert_eq!(peer_key_status, status::CRYPTO_OK);

    let mut signature = [0u8; p521::P521_SIGNATURE_DER_MAX_LEN];
    let mut signature_len = 0usize;
    let sign_status = unsafe {
        p521::rm_crypto_p521_sign_der_prehash(
            secret.as_ptr(),
            secret.len(),
            message.as_ptr(),
            message.len(),
            signature.as_mut_ptr(),
            signature.len(),
            &mut signature_len,
        )
    };
    assert_eq!(sign_status, status::CRYPTO_OK);
    assert!(signature_len > 0);
    let verify_status = unsafe {
        p521::rm_crypto_p521_verify_der_prehash(
            signature.as_ptr(),
            signature_len,
            message.as_ptr(),
            message.len(),
            public.as_ptr(),
            public.len(),
        )
    };
    assert_eq!(verify_status, status::CRYPTO_OK);

    let mut shared_one = [0u8; p521::P521_SHARED_SECRET_LEN];
    let mut shared_two = [0u8; p521::P521_SHARED_SECRET_LEN];
    let derive_one_status = unsafe {
        p521::rm_crypto_p521_derive_shared_secret(
            secret.as_ptr(),
            secret.len(),
            peer_public.as_ptr(),
            peer_public.len(),
            shared_one.as_mut_ptr(),
            shared_one.len(),
        )
    };
    let derive_two_status = unsafe {
        p521::rm_crypto_p521_derive_shared_secret(
            peer_secret.as_ptr(),
            peer_secret.len(),
            public.as_ptr(),
            public.len(),
            shared_two.as_mut_ptr(),
            shared_two.len(),
        )
    };
    assert_eq!(derive_one_status, status::CRYPTO_OK);
    assert_eq!(derive_two_status, status::CRYPTO_OK);
    assert_eq!(shared_one, shared_two);
    assert_ne!(shared_one, [0u8; p521::P521_SHARED_SECRET_LEN]);

    let mut uncompressed = [0u8; p521::P521_PUBLIC_KEY_UNCOMPRESSED_LEN];
    let decompress_status = unsafe {
        p521::rm_crypto_p521_decompress_public_key(
            public.as_ptr(),
            public.len(),
            uncompressed.as_mut_ptr(),
            uncompressed.len(),
        )
    };
    assert_eq!(decompress_status, status::CRYPTO_OK);

    let mut recompressed = [0u8; p521::P521_PUBLIC_KEY_COMPRESSED_LEN];
    let compress_status = unsafe {
        p521::rm_crypto_p521_compress_public_key(
            uncompressed.as_ptr(),
            uncompressed.len(),
            recompressed.as_mut_ptr(),
            recompressed.len(),
        )
    };
    assert_eq!(compress_status, status::CRYPTO_OK);
    assert_eq!(recompressed, public);
}

#[test]
fn secp256k1_ffi_covers_keygen_sign_verify_and_encoding() {
    let message = b"secp256k1 ffi";
    let mut public = [0u8; secp256k1::SECP256K1_PUBLIC_KEY_COMPRESSED_LEN];
    let mut secret = [0u8; secp256k1::SECP256K1_SECRET_KEY_LEN];
    let key_status = unsafe {
        secp256k1::rm_crypto_secp256k1_generate_keypair(
            public.as_mut_ptr(),
            public.len(),
            secret.as_mut_ptr(),
            secret.len(),
        )
    };
    assert_eq!(key_status, status::CRYPTO_OK);

    let mut signature = [0u8; secp256k1::SECP256K1_SIGNATURE_LEN];
    let sign_status = unsafe {
        secp256k1::rm_crypto_secp256k1_sign(
            secret.as_ptr(),
            secret.len(),
            message.as_ptr(),
            message.len(),
            signature.as_mut_ptr(),
            signature.len(),
        )
    };
    assert_eq!(sign_status, status::CRYPTO_OK);
    let verify_status = unsafe {
        secp256k1::rm_crypto_secp256k1_verify(
            signature.as_ptr(),
            signature.len(),
            message.as_ptr(),
            message.len(),
            public.as_ptr(),
            public.len(),
        )
    };
    assert_eq!(verify_status, status::CRYPTO_OK);

    let mut encoded = [0u8; secp256k1::SECP256K1_PUBLIC_KEY_COMPRESSED_LEN];
    let encode_status = unsafe {
        secp256k1::rm_crypto_secp256k1_encode_public_key(
            public.as_ptr(),
            public.len(),
            encoded.as_mut_ptr(),
            encoded.len(),
        )
    };
    assert_eq!(encode_status, status::CRYPTO_OK);
    assert_eq!(encoded, public);

    let mut decoded = [0u8; secp256k1::SECP256K1_PUBLIC_KEY_COMPRESSED_LEN];
    let decode_status = unsafe {
        secp256k1::rm_crypto_secp256k1_decode_public_key(
            encoded.as_ptr(),
            encoded.len(),
            decoded.as_mut_ptr(),
            decoded.len(),
        )
    };
    assert_eq!(decode_status, status::CRYPTO_OK);
    assert_eq!(decoded, public);

    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    let decompress_status = unsafe {
        secp256k1::rm_crypto_secp256k1_decompress_public_key(
            public.as_ptr(),
            public.len(),
            x.as_mut_ptr(),
            x.len(),
            y.as_mut_ptr(),
            y.len(),
        )
    };
    assert_eq!(decompress_status, status::CRYPTO_OK);
}
