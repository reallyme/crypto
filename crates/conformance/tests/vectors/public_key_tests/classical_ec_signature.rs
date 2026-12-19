// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn p256_vector_invariants() -> Result<(), VectorTestError> {
    let v = load("p256.json")?;
    let sk = b64u_to_bytes(field_string(&v, "secret_key")?)?;
    let pk_c = b64u_to_bytes(field_string(&v, "public_key_compressed")?)?;
    let pk_u = b64u_to_bytes(field_string(&v, "public_key_uncompressed")?)?;
    let peer_sk = b64u_to_bytes(field_string(&v, "peer_secret_key")?)?;
    let peer_pk_c = b64u_to_bytes(field_string(&v, "peer_public_key_compressed")?)?;
    let peer_pk_u = b64u_to_bytes(field_string(&v, "peer_public_key_uncompressed")?)?;
    let shared_secret = b64u_to_bytes(field_string(&v, "shared_secret")?)?;

    assert_eq!(sk.len(), 32);
    assert_eq!(pk_c.len(), 33);
    assert!(pk_c[0] == 0x02 || pk_c[0] == 0x03);
    assert_eq!(pk_u.len(), 65);
    assert_eq!(pk_u[0], 0x04);
    assert_eq!(peer_sk.len(), 32);
    assert_eq!(peer_pk_c.len(), 33);
    assert!(peer_pk_c[0] == 0x02 || peer_pk_c[0] == 0x03);
    assert_eq!(peer_pk_u.len(), 65);
    assert_eq!(peer_pk_u[0], 0x04);
    assert_eq!(shared_secret.len(), 32);

    let recomputed = decompress_p256(&pk_c).map_err(|_| VectorTestError::P256Decompress)?;
    assert_eq!(recomputed, pk_u);
    let recomputed_peer =
        decompress_p256(&peer_pk_c).map_err(|_| VectorTestError::P256Decompress)?;
    assert_eq!(recomputed_peer, peer_pk_u);

    let derived =
        derive_p256_shared_secret(&sk, &peer_pk_c).map_err(|_| VectorTestError::P256Ecdh)?;
    let peer_derived =
        derive_p256_shared_secret(&peer_sk, &pk_c).map_err(|_| VectorTestError::P256Ecdh)?;
    assert_eq!(derived.as_slice(), shared_secret.as_slice());
    assert_eq!(peer_derived.as_slice(), shared_secret.as_slice());

    // ECDSA (ES256): deterministic for the Rust package lane. Re-signing must
    // reproduce the vector byte-for-byte; verify accepts it; a tampered
    // signature is rejected. Platform native lanes may verify this vector
    // without claiming deterministic or canonical-S emit.
    let message = b64u_to_bytes(field_string(&v, "ecdsa_message")?)?;
    let signature = b64u_to_bytes(field_string(&v, "ecdsa_signature_der")?)?;
    let resigned = sign_p256_sha256_message_der(&sk, &message).map_err(|_| VectorTestError::EcdsaSign)?;
    assert_eq!(
        resigned, signature,
        "P-256 ECDSA deterministic Rust signing must match the vector"
    );
    let canonical = sign_p256_sha256_message_low_s_der(&sk, &message)
        .map_err(|_| VectorTestError::EcdsaSign)?;
    let normalized =
        normalize_p256_ecdsa_der_low_s(&signature).map_err(|_| VectorTestError::EcdsaSign)?;
    assert_eq!(
        canonical, normalized,
        "the explicit message signer must canonicalize the legacy high-S vector"
    );
    assert_ne!(
        canonical, signature,
        "the compatibility signer must preserve the committed high-S bytes"
    );
    verify_p256_sha256_message_der_interoperable(&signature, &message, &pk_c)
        .map_err(|_| VectorTestError::EcdsaVerify)?;
    verify_p256_sha256_message_der_interoperable(&canonical, &message, &pk_c)
        .map_err(|_| VectorTestError::EcdsaVerify)?;
    let mut tampered = signature;
    tampered[0] ^= 0x01;
    assert_eq!(
        verify_p256_sha256_message_der_interoperable(&tampered, &message, &pk_c),
        Err(crypto_core::CryptoError::PRIMITIVE_INVALID_SIGNATURE)
    );
    Ok(())
}

type SharedSecretDeriver =
    fn(&[u8], &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, crypto_core::CryptoError>;

type EcdsaVerifier = fn(&[u8], &[u8], &[u8]) -> Result<(), crypto_core::CryptoError>;

#[test]
fn shared_ecdsa_encoding_vectors_reject_ber_and_hybrid_keys() -> Result<(), VectorTestError> {
    let cases: [(&str, &str, &str, EcdsaVerifier); 3] = [
        (
            "p256.json",
            "ecdsa_message",
            "ecdsa_signature_der",
            verify_p256_sha256_message_der_interoperable,
        ),
        (
            "p384.json",
            "message",
            "signature_der",
            verify_p384_sha384_message_der,
        ),
        (
            "p521.json",
            "message",
            "signature_der",
            verify_p521_sha512_message_der,
        ),
    ];
    for (name, message_field, signature_field, verify) in cases {
        let vector = load(name)?;
        let message = b64u_to_bytes(field_string(&vector, message_field)?)?;
        let signature = b64u_to_bytes(field_string(&vector, signature_field)?)?;
        let public_key = b64u_to_bytes(field_string(&vector, "public_key_compressed")?)?;
        verify(&signature, &message, &public_key).map_err(|_| VectorTestError::EcdsaVerify)?;
        for field in [
            "signature_der_nonminimal_sequence_length",
            "signature_der_indefinite_sequence_length",
            "signature_der_nonminimal_integer_length",
        ] {
            let malformed = b64u_to_bytes(field_string(&vector, field)?)?;
            assert_eq!(
                verify(&malformed, &message, &public_key),
                Err(crypto_core::CryptoError::PRIMITIVE_INVALID_SIGNATURE),
                "{name}: {field}"
            );
        }
        for field in ["public_key_hybrid_even", "public_key_hybrid_odd"] {
            let malformed = b64u_to_bytes(field_string(&vector, field)?)?;
            assert_eq!(
                verify(&signature, &message, &malformed),
                Err(crypto_core::CryptoError::PRIMITIVE_INVALID_KEY),
                "{name}: {field}"
            );
        }
    }
    Ok(())
}

struct Sec1EcdsaVectorCase<Decompress, Verify> {
    vector_name: &'static str,
    secret_key_len: usize,
    compressed_len: usize,
    uncompressed_len: usize,
    shared_secret_len: usize,
    decompress: Decompress,
    derive_shared_secret: SharedSecretDeriver,
    verify: Verify,
}

fn verify_sec1_ecdsa_vector<Decompress, Verify>(
    case: Sec1EcdsaVectorCase<Decompress, Verify>,
) -> Result<(), VectorTestError>
where
    Decompress: Fn(&[u8]) -> Result<Vec<u8>, crypto_core::CryptoError>,
    Verify: Fn(&[u8], &[u8], &[u8]) -> Result<(), crypto_core::CryptoError>,
{
    let v = load(case.vector_name)?;
    let sk = b64u_to_bytes(field_string(&v, "secret_key")?)?;
    let pk_c = b64u_to_bytes(field_string(&v, "public_key_compressed")?)?;
    let pk_u = b64u_to_bytes(field_string(&v, "public_key_uncompressed")?)?;
    let peer_sk = b64u_to_bytes(field_string(&v, "peer_secret_key")?)?;
    let peer_pk_c = b64u_to_bytes(field_string(&v, "peer_public_key_compressed")?)?;
    let peer_pk_u = b64u_to_bytes(field_string(&v, "peer_public_key_uncompressed")?)?;
    let shared_secret = b64u_to_bytes(field_string(&v, "shared_secret")?)?;
    let message = b64u_to_bytes(field_string(&v, "message")?)?;
    let signature = b64u_to_bytes(field_string(&v, "signature_der")?)?;

    assert_eq!(sk.len(), case.secret_key_len);
    assert_eq!(pk_c.len(), case.compressed_len);
    assert!(pk_c[0] == 0x02 || pk_c[0] == 0x03);
    assert_eq!(pk_u.len(), case.uncompressed_len);
    assert_eq!(pk_u[0], 0x04);
    assert_eq!(peer_sk.len(), case.secret_key_len);
    assert_eq!(peer_pk_c.len(), case.compressed_len);
    assert!(peer_pk_c[0] == 0x02 || peer_pk_c[0] == 0x03);
    assert_eq!(peer_pk_u.len(), case.uncompressed_len);
    assert_eq!(peer_pk_u[0], 0x04);
    assert_eq!(shared_secret.len(), case.shared_secret_len);

    let recomputed = (case.decompress)(&pk_c).map_err(|_| VectorTestError::Sec1Decompress)?;
    assert_eq!(recomputed, pk_u);
    let recomputed_peer =
        (case.decompress)(&peer_pk_c).map_err(|_| VectorTestError::Sec1Decompress)?;
    assert_eq!(recomputed_peer, peer_pk_u);

    let derived =
        (case.derive_shared_secret)(&sk, &peer_pk_c).map_err(|_| VectorTestError::P256Ecdh)?;
    let peer_derived =
        (case.derive_shared_secret)(&peer_sk, &pk_c).map_err(|_| VectorTestError::P256Ecdh)?;
    assert_eq!(derived.as_slice(), shared_secret.as_slice());
    assert_eq!(peer_derived.as_slice(), shared_secret.as_slice());

    (case.verify)(&signature, &message, &pk_c).map_err(|_| VectorTestError::EcdsaVerify)?;

    let mut tampered = signature;
    tampered[0] ^= 0x01;
    assert_eq!(
        (case.verify)(&tampered, &message, &pk_c),
        Err(crypto_core::CryptoError::PRIMITIVE_INVALID_SIGNATURE)
    );
    Ok(())
}

#[test]
fn p384_vector_invariants() -> Result<(), VectorTestError> {
    verify_sec1_ecdsa_vector(Sec1EcdsaVectorCase {
        vector_name: "p384.json",
        secret_key_len: 48,
        compressed_len: 49,
        uncompressed_len: 97,
        shared_secret_len: 48,
        decompress: decompress_p384,
        derive_shared_secret: derive_p384_shared_secret,
        verify: verify_p384_sha384_message_der,
    })
}

#[test]
fn p521_vector_invariants() -> Result<(), VectorTestError> {
    verify_sec1_ecdsa_vector(Sec1EcdsaVectorCase {
        vector_name: "p521.json",
        secret_key_len: 66,
        compressed_len: 67,
        uncompressed_len: 133,
        shared_secret_len: 66,
        decompress: decompress_p521,
        derive_shared_secret: derive_p521_shared_secret,
        verify: verify_p521_sha512_message_der,
    })
}

#[test]
fn ed25519_vector_invariants() -> Result<(), VectorTestError> {
    let v = load("ed25519.json")?;
    let sk = b64u_to_bytes(field_string(&v, "secret_key")?)?;
    let pk = b64u_to_bytes(field_string(&v, "public_key")?)?;
    let message = b64u_to_bytes(field_string(&v, "message")?)?;
    let signature = b64u_to_bytes(field_string(&v, "signature")?)?;

    assert_eq!(sk.len(), 32);
    assert_eq!(pk.len(), 32);
    assert_eq!(signature.len(), 64);
    assert_eq!(
        sign_ed25519(&sk, &message).map_err(|_| VectorTestError::Ed25519Sign)?,
        signature
    );
    verify_ed25519(&pk, &message, &signature).map_err(|_| VectorTestError::Ed25519Verify)?;
    Ok(())
}

#[test]
fn secp256k1_vector_invariants() -> Result<(), VectorTestError> {
    let v = load("secp256k1.json")?;
    let sk = b64u_to_bytes(field_string(&v, "secret_key")?)?;
    let pk = b64u_to_bytes(field_string(&v, "public_key_compressed")?)?;

    assert_eq!(sk.len(), 32);
    assert_eq!(pk.len(), 33);
    assert!(pk[0] == 0x02 || pk[0] == 0x03);

    // ECDSA (ES256K): deterministic, SHA-256 prehashed, 64-byte compact low-S.
    // Re-signing must reproduce the vector byte-for-byte (locks every lane to
    // the same emit convention); verify accepts it and rejects a tampered one
    // (verify enforces low-S / rejects the high-S twin).
    let message = b64u_to_bytes(field_string(&v, "ecdsa_message")?)?;
    let signature = b64u_to_bytes(field_string(&v, "ecdsa_signature_compact")?)?;
    assert_eq!(signature.len(), 64);
    let resigned = sign_secp256k1(&sk, &message).map_err(|_| VectorTestError::EcdsaSign)?;
    assert_eq!(
        resigned, signature,
        "secp256k1 ECDSA is deterministic and low-S; re-signing must match the vector"
    );
    verify_secp256k1(&signature, &message, &pk).map_err(|_| VectorTestError::EcdsaVerify)?;
    let mut tampered = signature;
    tampered[0] ^= 0x01;
    assert_eq!(
        verify_secp256k1(&tampered, &message, &pk),
        Err(crypto_core::CryptoError::PRIMITIVE_INVALID_SIGNATURE)
    );
    Ok(())
}

#[test]
fn bip340_schnorr_vector_known_answer() -> Result<(), VectorTestError> {
    let v = load("bip340_schnorr.json")?;
    let secret_key = b64u_to_bytes(field_string(&v, "secret_key")?)?;
    let public_key = b64u_to_bytes(field_string(&v, "public_key_xonly")?)?;
    let message = b64u_to_bytes(field_string(&v, "message")?)?;
    let aux_rand = b64u_to_bytes(field_string(&v, "aux_rand")?)?;
    let expected_signature = b64u_to_bytes(field_string(&v, "signature")?)?;

    assert_eq!(field_string(&v, "public_key_format")?, "x-only");
    assert_eq!(secret_key.len(), 32);
    assert_eq!(public_key.len(), 32);
    assert_eq!(message.len(), 32);
    assert_eq!(aux_rand.len(), 32);
    assert_eq!(expected_signature.len(), 64);

    let derived_public = derive_bip340_schnorr_public_key(&secret_key)
        .map_err(|_| VectorTestError::Bip340SchnorrOperation)?;
    if derived_public != public_key {
        return Err(VectorTestError::Bip340SchnorrMismatch);
    }

    let signature = sign_bip340_schnorr(&secret_key, &message, &aux_rand)
        .map_err(|_| VectorTestError::Bip340SchnorrOperation)?;
    if signature != expected_signature {
        return Err(VectorTestError::Bip340SchnorrMismatch);
    }

    verify_bip340_schnorr(&expected_signature, &message, &public_key)
        .map_err(|_| VectorTestError::Bip340SchnorrOperation)?;

    for field in [
        "invalid_off_curve_public_key_xonly",
        "invalid_out_of_range_public_key_xonly",
    ] {
        let invalid_key = b64u_to_bytes(field_string(&v, field)?)?;
        assert_eq!(
            verify_bip340_schnorr(&expected_signature, &message, &invalid_key),
            Err(crypto_core::CryptoError::PRIMITIVE_INVALID_KEY),
        );
    }

    let mut tampered = expected_signature;
    tampered[0] ^= 0x01;
    assert_eq!(
        verify_bip340_schnorr(&tampered, &message, &public_key),
        Err(crypto_core::CryptoError::PRIMITIVE_INVALID_SIGNATURE)
    );

    Ok(())
}
