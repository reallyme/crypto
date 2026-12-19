// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Compile-only entrypoints keep unknown caller inputs visible through LTO.
// These exports belong only to the isolated inspection crate, never a package.
// Distinct exports prevent one protected operation in a combined probe from
// hiding a different public operation whose cleanup boundary was removed.
macro_rules! key_import_probe {
    ($name:ident, $api:path, $width:literal) => {
        #[unsafe(no_mangle)]
        pub fn $name(key: &[u8; $width]) {
            let _ = core::hint::black_box($api(key));
        }
    };
}
macro_rules! generate_probe {
    ($name:ident, $api:path) => {
        #[unsafe(no_mangle)]
        pub fn $name() {
            let _ = core::hint::black_box($api());
        }
    };
}
macro_rules! binary_probe {
    ($name:ident, $api:path) => {
        #[unsafe(no_mangle)]
        pub fn $name(key: &[u8], input: &[u8]) {
            let _ = core::hint::black_box($api(key, input));
        }
    };
}
key_import_probe!(
    probe_import_p256,
    crypto_p256::generate_p256_keypair_from_secret_key,
    32
);
key_import_probe!(
    probe_import_p384,
    crypto_p384::generate_p384_keypair_from_secret_key,
    48
);
key_import_probe!(
    probe_import_p521,
    crypto_p521::generate_p521_keypair_from_secret_key,
    66
);
generate_probe!(probe_generate_p256, crypto_p256::generate_p256_keypair);
generate_probe!(probe_generate_p384, crypto_p384::generate_p384_keypair);
generate_probe!(probe_generate_p521, crypto_p521::generate_p521_keypair);

#[unsafe(no_mangle)]
pub fn probe_hkdf_sha512(
    ikm: &reallyme_crypto::hkdf::HkdfInputKeyMaterial,
    salt: &reallyme_crypto::hkdf::HkdfSalt,
    info: &reallyme_crypto::hkdf::HkdfInfo,
) {
    // Two SHA-512 blocks retain the previous-block handoff during inspection.
    let request = reallyme_crypto::hkdf::DeriveRequest {
        suite: reallyme_crypto::hkdf::HkdfSuite::Sha2_512,
        ikm,
        salt: Some(salt),
        info,
    };
    let _ = core::hint::black_box(reallyme_crypto::hkdf::derive_hkdf::<128>(&request));
}

binary_probe!(probe_agree_p256, crypto_p256::derive_p256_shared_secret);
binary_probe!(probe_agree_p384, crypto_p384::derive_p384_shared_secret);
binary_probe!(probe_agree_p521, crypto_p521::derive_p521_shared_secret);
binary_probe!(probe_sign_p256, crypto_p256::sign_p256_sha256_message_der);
binary_probe!(
    probe_sign_message_p256,
    crypto_p256::sign_p256_sha256_message_low_s_der
);
binary_probe!(probe_sign_p384, crypto_p384::sign_p384_sha384_message_der);
binary_probe!(probe_sign_p521, crypto_p521::sign_p521_sha512_message_der);
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub fn probe_pkcs8_p256(input: &[u8]) {
    let _ = core::hint::black_box(crypto_p256::private_key_from_pkcs8_der(input));
}
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub fn probe_sec1_p256(input: &[u8]) {
    let _ = core::hint::black_box(crypto_p256::private_key_from_sec1_der(input));
}
#[cfg(not(target_arch = "wasm32"))]
key_import_probe!(
    probe_public_p256,
    crypto_p256::compressed_public_key_from_private_key,
    32
);

#[unsafe(no_mangle)]
pub fn probe_group_validate(group: reallyme_crypto::prime_groups::PrimeGroup, input: &[u8]) {
    let _ = core::hint::black_box(group.element(input));
}
#[unsafe(no_mangle)]
pub fn probe_group_multiply(
    scalar: &reallyme_crypto::prime_groups::GroupScalar,
    base: &reallyme_crypto::prime_groups::GroupElement,
) {
    let _ = core::hint::black_box(scalar.multiply(base));
}
#[unsafe(no_mangle)]
pub fn probe_group_public(scalar: &reallyme_crypto::prime_groups::GroupScalar) {
    let _ = core::hint::black_box(scalar.public_element());
}
#[unsafe(no_mangle)]
pub fn probe_group_combine(
    group: reallyme_crypto::prime_groups::PrimeGroup,
    scalar: &[u8],
    base: &reallyme_crypto::prime_groups::GroupElement,
    offset: &reallyme_crypto::prime_groups::GroupElement,
) {
    let _ = core::hint::black_box(group.linear_combination(scalar, base, offset));
}
#[unsafe(no_mangle)]
pub fn probe_explicit_import(curve: reallyme_crypto::ecdsa_explicit::EcdsaCurve, scalar: &[u8]) {
    let _ = core::hint::black_box(reallyme_crypto::ecdsa_explicit::EcdsaKey::import(
        curve, scalar,
    ));
}
#[unsafe(no_mangle)]
pub fn probe_explicit_generate(curve: reallyme_crypto::ecdsa_explicit::EcdsaCurve) {
    let _ = core::hint::black_box(reallyme_crypto::ecdsa_explicit::EcdsaKey::generate(curve));
}
#[unsafe(no_mangle)]
pub fn probe_explicit_sign(
    key: &reallyme_crypto::ecdsa_explicit::EcdsaKey,
    input: reallyme_crypto::ecdsa_explicit::EcdsaInput<'_>,
    encoding: reallyme_crypto::ecdsa_explicit::EcdsaEncoding,
) {
    let _ = core::hint::black_box(key.sign(input, encoding));
}
#[unsafe(no_mangle)]
pub fn probe_explicit_agree(key: &reallyme_crypto::ecdsa_explicit::EcdsaKey, peer: &[u8]) {
    let _ = core::hint::black_box(key.agree(peer));
}
#[unsafe(no_mangle)]
pub fn probe_base_import(scalar: &[u8]) {
    let _ = core::hint::black_box(crypto_hpke::base_p256::P256RecipientKey::import(scalar));
}
generate_probe!(
    probe_base_generate,
    crypto_hpke::base_p256::P256RecipientKey::generate
);
#[unsafe(no_mangle)]
pub fn probe_base_seal(peer: &[u8], info: &[u8], plaintext: &[u8]) {
    let _ = core::hint::black_box(crypto_hpke::base_p256::seal(peer, info, plaintext));
}
#[unsafe(no_mangle)]
pub fn probe_base_open(
    key: &crypto_hpke::base_p256::P256RecipientKey,
    enc: &[u8],
    info: &[u8],
    ciphertext: &[u8],
) {
    let _ = core::hint::black_box(crypto_hpke::base_p256::open(key, enc, info, ciphertext));
}

// A separate export for each operation AND KEM prevents another branch of a
// runtime suite dispatch from masking a removed clearing boundary.
macro_rules! hpke_suite_probes {
    ($suite:expr, $derive:ident, $exact:ident, $generate:ident, $seal:ident, $open:ident,
     $sender:ident, $receiver:ident, $setup_sender:ident, $setup_receiver:ident,
     $psk_seal:ident, $psk_open:ident) => {
        #[unsafe(no_mangle)]
        pub fn $derive(ikm: &[u8]) {
            let _ = core::hint::black_box(crypto_hpke::derive_keypair_from_ikm($suite, ikm));
        }
        #[unsafe(no_mangle)]
        pub fn $exact(ikm: &[u8]) {
            let _ = core::hint::black_box(crypto_hpke::derive_keypair($suite, ikm));
        }
        #[unsafe(no_mangle)]
        pub fn $generate() {
            let _ = core::hint::black_box(crypto_hpke::keygen($suite));
        }
        #[unsafe(no_mangle)]
        pub fn $seal(peer: &[u8], info: &[u8], aad: &[u8], plaintext: &[u8]) {
            let _ = core::hint::black_box(crypto_hpke::seal_base(&crypto_hpke::HpkeSealRequest {
                suite: $suite,
                recipient_public_key: peer,
                info,
                aad,
                plaintext,
            }));
        }
        #[unsafe(no_mangle)]
        pub fn $open(scalar: &[u8], enc: &[u8], info: &[u8], aad: &[u8], ciphertext: &[u8]) {
            let _ = core::hint::black_box(crypto_hpke::open_base(&crypto_hpke::HpkeOpenRequest {
                suite: $suite,
                recipient_private_key: scalar,
                encapsulated_key: enc,
                info,
                aad,
                ciphertext,
            }));
        }
        #[unsafe(no_mangle)]
        pub fn $sender(peer: &[u8], info: &[u8], exporter_context: &[u8], output_length: usize) {
            let _ = core::hint::black_box(crypto_hpke::sender_export(
                &crypto_hpke::HpkeSenderExportRequest {
                    suite: $suite,
                    recipient_public_key: peer,
                    info,
                    exporter_context,
                    output_length,
                },
            ));
        }
        #[unsafe(no_mangle)]
        pub fn $receiver(
            scalar: &[u8],
            enc: &[u8],
            info: &[u8],
            exporter_context: &[u8],
            output_length: usize,
        ) {
            let _ = core::hint::black_box(crypto_hpke::receiver_export(
                &crypto_hpke::HpkeReceiverExportRequest {
                    suite: $suite,
                    recipient_private_key: scalar,
                    encapsulated_key: enc,
                    info,
                    exporter_context,
                    output_length,
                },
            ));
        }
        #[unsafe(no_mangle)]
        pub fn $setup_sender(
            peer: &[u8],
            info: &[u8],
            psk: crypto_hpke::HpkePskRef<'_>,
            psk_id: crypto_hpke::HpkePskIdRef<'_>,
        ) {
            let _ = core::hint::black_box(crypto_hpke::setup_sender_psk(
                &crypto_hpke::HpkePskSenderSetupRequest {
                    suite: $suite,
                    recipient_public_key: peer,
                    info,
                    psk,
                    psk_id,
                },
            ));
        }
        #[unsafe(no_mangle)]
        pub fn $setup_receiver(
            scalar: &[u8],
            enc: &[u8],
            info: &[u8],
            psk: crypto_hpke::HpkePskRef<'_>,
            psk_id: crypto_hpke::HpkePskIdRef<'_>,
        ) {
            let _ = core::hint::black_box(crypto_hpke::setup_receiver_psk(
                &crypto_hpke::HpkePskReceiverSetupRequest {
                    suite: $suite,
                    recipient_private_key: scalar,
                    encapsulated_key: enc,
                    info,
                    psk,
                    psk_id,
                },
            ));
        }
        #[unsafe(no_mangle)]
        pub fn $psk_seal(
            peer: &[u8],
            info: &[u8],
            aad: &[u8],
            plaintext: &[u8],
            psk: &[u8],
            psk_id: &[u8],
        ) {
            let _ =
                core::hint::black_box(crypto_hpke::seal_psk(&crypto_hpke::HpkePskSealRequest {
                    suite: $suite,
                    recipient_public_key: peer,
                    info,
                    aad,
                    plaintext,
                    psk,
                    psk_id,
                }));
        }
        #[unsafe(no_mangle)]
        pub fn $psk_open(
            scalar: &[u8],
            enc: &[u8],
            info: &[u8],
            aad: &[u8],
            ciphertext: &[u8],
            psk: &[u8],
            psk_id: &[u8],
        ) {
            let _ =
                core::hint::black_box(crypto_hpke::open_psk(&crypto_hpke::HpkePskOpenRequest {
                    suite: $suite,
                    recipient_private_key: scalar,
                    encapsulated_key: enc,
                    info,
                    aad,
                    ciphertext,
                    psk,
                    psk_id,
                }));
        }
    };
}

hpke_suite_probes!(
    crypto_hpke::HPKE_DHKEM_P256_HKDF_SHA256_AES128GCM,
    probe_hpke_p256_derive,
    probe_hpke_p256_exact,
    probe_hpke_p256_generate,
    probe_hpke_p256_seal,
    probe_hpke_p256_open,
    probe_hpke_p256_sender,
    probe_hpke_p256_receiver,
    probe_hpke_p256_setup_sender,
    probe_hpke_p256_setup_receiver,
    probe_hpke_p256_psk_seal,
    probe_hpke_p256_psk_open
);

hpke_suite_probes!(
    crypto_hpke::HPKE_DHKEM_P384_HKDF_SHA384_AES256GCM,
    probe_hpke_p384_derive,
    probe_hpke_p384_exact,
    probe_hpke_p384_generate,
    probe_hpke_p384_seal,
    probe_hpke_p384_open,
    probe_hpke_p384_sender,
    probe_hpke_p384_receiver,
    probe_hpke_p384_setup_sender,
    probe_hpke_p384_setup_receiver,
    probe_hpke_p384_psk_seal,
    probe_hpke_p384_psk_open
);

hpke_suite_probes!(
    crypto_hpke::HPKE_DHKEM_P521_HKDF_SHA512_AES256GCM,
    probe_hpke_p521_derive,
    probe_hpke_p521_exact,
    probe_hpke_p521_generate,
    probe_hpke_p521_seal,
    probe_hpke_p521_open,
    probe_hpke_p521_sender,
    probe_hpke_p521_receiver,
    probe_hpke_p521_setup_sender,
    probe_hpke_p521_setup_receiver,
    probe_hpke_p521_psk_seal,
    probe_hpke_p521_psk_open
);

hpke_suite_probes!(
    crypto_hpke::HPKE_MLKEM768P256_SHAKE256_AES256GCM,
    probe_hpke_mlp256_derive,
    probe_hpke_mlp256_exact,
    probe_hpke_mlp256_generate,
    probe_hpke_mlp256_seal,
    probe_hpke_mlp256_open,
    probe_hpke_mlp256_sender,
    probe_hpke_mlp256_receiver,
    probe_hpke_mlp256_setup_sender,
    probe_hpke_mlp256_setup_receiver,
    probe_hpke_mlp256_psk_seal,
    probe_hpke_mlp256_psk_open
);

hpke_suite_probes!(
    crypto_hpke::HPKE_MLKEM1024P384_HKDF_SHA384_AES256GCM,
    probe_hpke_mlp384_derive,
    probe_hpke_mlp384_exact,
    probe_hpke_mlp384_generate,
    probe_hpke_mlp384_seal,
    probe_hpke_mlp384_open,
    probe_hpke_mlp384_sender,
    probe_hpke_mlp384_receiver,
    probe_hpke_mlp384_setup_sender,
    probe_hpke_mlp384_setup_receiver,
    probe_hpke_mlp384_psk_seal,
    probe_hpke_mlp384_psk_open
);
