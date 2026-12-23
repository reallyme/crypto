// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! JNI adapters for Rust-owned HPKE operations.
#![allow(unsafe_code)]

//! JNI adapters for Rust-owned RFC 9180 HPKE Base operations.

use crypto_core::CryptoError;
use jni::objects::{JByteArray, JClass};
use jni::sys::{jbyteArray, jint};
use jni::EnvUnowned;
use reallyme_crypto::hpke::{
    HpkeAeadId, HpkeKdfId, HpkeKemId, HpkeOpenRequest, HpkeSealRequest, HpkeSuite,
};
use reallyme_crypto::operations::hpke::{open_base, seal_base};

use crate::error_status::hpke_status;
use crate::kotlin_protocol_support::{hpke_ciphertext, input, pair, run};

fn suite(kem: jint, kdf: jint, aead: jint) -> Result<HpkeSuite, CryptoError> {
    let kem = u16::try_from(kem).map_err(|_| CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
    let kdf = u16::try_from(kdf).map_err(|_| CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
    let aead = u16::try_from(aead).map_err(|_| CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
    let suite = HpkeSuite::new(
        HpkeKemId::try_from(kem)?,
        HpkeKdfId::try_from(kdf)?,
        HpkeAeadId::try_from(aead)?,
    );
    if suite != reallyme_crypto::hpke::HPKE_DHKEM_P256_HKDF_SHA256_AES256GCM
        && suite != reallyme_crypto::hpke::HPKE_DHKEM_X25519_HKDF_SHA256_CHACHA20POLY1305
    {
        return Err(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM);
    }
    Ok(suite)
}

include!("gen/kotlin_hpke.rs");
