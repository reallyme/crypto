// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected protobuf adapters for the existing public-only JWK model.

use crate::jwk::copy_text::{check_length, copy_optional_string};
use crate::jwk::{decode_akp_public_key, BorrowedJwk};
use crate::{Jwk, JwkOptions, Jwks};
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::public_jwk::Key, CryptoJwkOptions, PublicAkpJwk, PublicEcJwk, PublicJwk,
    PublicJwks, PublicOkpJwk,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod identify_key;

use identify_key::{identity, metadata, Shape};

impl TryFrom<&CryptoJwkOptions> for JwkOptions {
    type Error = CryptoError;
    fn try_from(value: &CryptoJwkOptions) -> Result<Self, Self::Error> {
        let kid = read_optional_text(value.kid.as_deref())?;
        // Install the generated clearing owner before allocating a correlating ID.
        let mut options = Self {
            alg: value.alg,
            use_sig: value.use_sig,
            use_enc: value.use_enc,
            kid: None,
        };
        copy_optional_string(&mut options.kid, kid)?;
        Ok(options)
    }
}
impl TryFrom<&JwkOptions> for CryptoJwkOptions {
    type Error = CryptoError;
    // Establish each clearing output owner before copying correlating fields.
    #[allow(clippy::field_reassign_with_default)]
    fn try_from(value: &JwkOptions) -> Result<Self, Self::Error> {
        if let Some(kid) = &value.kid {
            check_length(kid.as_bytes())?;
        }
        let mut output = Self::default();
        output.alg = value.alg;
        output.use_sig = value.use_sig;
        output.use_enc = value.use_enc;
        copy_optional_bytes(&mut output.kid, value.kid.as_deref())?;
        Ok(output)
    }
}

include!("gen/protected_keys.rs");

impl TryFrom<Jwk> for ProtectedJwk {
    type Error = CryptoError;
    fn try_from(jwk: Jwk) -> Result<Self, Self::Error> {
        let owner = Self { jwk };
        let _public_key = Zeroizing::new(owner.jwk.public_key_bytes()?);
        Ok(owner)
    }
}

impl Zeroize for ProtectedJwk {
    fn zeroize(&mut self) {
        self.jwk.zeroize();
    }
}
impl TryFrom<&PublicJwk> for ProtectedJwk {
    type Error = CryptoError;
    fn try_from(value: &PublicJwk) -> Result<Self, Self::Error> {
        let fields = match &value.key {
            Some(Key::Ec(value)) => {
                let metadata = metadata(value.key_algorithm, Shape::Ec)?;
                let alg = read_optional_text(value.alg.as_deref())?;
                let usage = read_optional_text(value.usage.as_deref())?;
                let x = read_text(&value.x_base64url)?;
                let y = read_text(&value.y_base64url)?;
                let kid = read_optional_text(value.kid.as_deref())?;
                BorrowedJwk::Ec {
                    crv: metadata.curve,
                    x,
                    y,
                    alg,
                    use_: usage,
                    kid,
                }
            }
            Some(Key::Okp(value)) => {
                let metadata = metadata(value.key_algorithm, Shape::Okp)?;
                let alg = read_optional_text(value.alg.as_deref())?;
                let usage = read_optional_text(value.usage.as_deref())?;
                let x = read_text(&value.x_base64url)?;
                let kid = read_optional_text(value.kid.as_deref())?;
                BorrowedJwk::Okp {
                    crv: metadata.curve,
                    x,
                    alg,
                    use_: usage,
                    kid,
                }
            }
            Some(Key::Akp(value)) => {
                let metadata = metadata(value.key_algorithm, Shape::Akp)?;
                let usage = read_optional_text(value.usage.as_deref())?;
                let public_key = read_text(&value.public_key_base64url)?;
                let kid = read_optional_text(value.kid.as_deref())?;
                // Validate the borrowed key before reserving space for the
                // JWK, so invalid public members cannot trigger a large copy.
                let _public_key = Zeroizing::new(decode_akp_public_key(
                    metadata.algorithm,
                    usage,
                    public_key,
                )?);
                return Ok(Self {
                    jwk: BorrowedJwk::Akp {
                        alg: metadata.algorithm,
                        public_key,
                        use_: usage,
                        kid,
                    }
                    .into_native()?,
                });
            }
            None => return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER),
        };
        Self::try_from(fields.into_native()?)
    }
}
impl TryFrom<&Jwk> for PublicJwk {
    type Error = CryptoError;
    // Establish each clearing output owner before copying correlating fields.
    #[allow(clippy::field_reassign_with_default)]
    fn try_from(value: &Jwk) -> Result<Self, Self::Error> {
        let _public_key = Zeroizing::new(value.public_key_bytes()?);
        let key = match value {
            Jwk::Ec(value) => {
                let identity = identity(Shape::Ec, &value.crv)?;
                check_length(value.x.as_bytes())?;
                check_length(value.y.as_bytes())?;
                check_optional_text(&value.kid)?;
                let mut output = PublicEcJwk::default();
                output.key_algorithm = identity.into();
                copy_into(&mut output.x_base64url, value.x.as_bytes())?;
                copy_into(&mut output.y_base64url, value.y.as_bytes())?;
                copy_optional_bytes(&mut output.alg, value.alg.as_deref())?;
                copy_optional_bytes(&mut output.usage, value.use_.as_deref())?;
                copy_optional_bytes(&mut output.kid, value.kid.as_deref())?;
                Key::Ec(Box::new(output))
            }
            Jwk::Okp(value) => {
                let identity = identity(Shape::Okp, &value.crv)?;
                check_length(value.x.as_bytes())?;
                check_optional_text(&value.kid)?;
                let mut output = PublicOkpJwk::default();
                output.key_algorithm = identity.into();
                copy_into(&mut output.x_base64url, value.x.as_bytes())?;
                copy_optional_bytes(&mut output.alg, value.alg.as_deref())?;
                copy_optional_bytes(&mut output.usage, value.use_.as_deref())?;
                copy_optional_bytes(&mut output.kid, value.kid.as_deref())?;
                Key::Okp(Box::new(output))
            }
            Jwk::Akp(value) => {
                let identity = identity(Shape::Akp, &value.alg)?;
                check_length(value.public_key.as_bytes())?;
                check_optional_text(&value.kid)?;
                let mut output = PublicAkpJwk::default();
                output.key_algorithm = identity.into();
                copy_into(
                    &mut output.public_key_base64url,
                    value.public_key.as_bytes(),
                )?;
                copy_optional_bytes(&mut output.usage, value.use_.as_deref())?;
                copy_optional_bytes(&mut output.kid, value.kid.as_deref())?;
                Key::Akp(Box::new(output))
            }
        };
        Ok(Self { key: Some(key) })
    }
}

impl Zeroize for ProtectedJwks {
    fn zeroize(&mut self) {
        self.jwks.clear_keys();
    }
}
// Native sets enforce the size limit. Validate each public point as well
// before exposing a protected set, including through Serde's try_from.
impl TryFrom<Jwks> for ProtectedJwks {
    type Error = CryptoError;

    fn try_from(jwks: Jwks) -> Result<Self, Self::Error> {
        let owner = Self { jwks };
        for key in owner.jwks.keys() {
            let _public_key = Zeroizing::new(key.public_key_bytes()?);
        }
        Ok(owner)
    }
}
impl TryFrom<&PublicJwks> for ProtectedJwks {
    type Error = CryptoError;
    fn try_from(value: &PublicJwks) -> Result<Self, Self::Error> {
        Jwks::check_count(value.keys.len())?;
        let mut keys = Vec::new();
        keys.try_reserve_exact(value.keys.len())
            .map_err(|_| CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
        for key in &value.keys {
            keys.push(ProtectedJwk::try_from(key)?.jwk);
        }
        Ok(Self {
            jwks: Jwks::new(keys)?,
        })
    }
}
impl TryFrom<&Jwks> for PublicJwks {
    type Error = CryptoError;
    fn try_from(value: &Jwks) -> Result<Self, Self::Error> {
        // Reserve before inserting any guarded element. List takes ownership of
        // this allocation without copying; a failed conversion drops each owner.
        let mut keys = Vec::new();
        keys.try_reserve_exact(value.keys().len())
            .map_err(|_| CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED)?;
        for key in value.keys() {
            keys.push(PublicJwk::try_from(key)?);
        }
        Ok(Self { keys: keys.into() })
    }
}

fn check_optional_text(value: &Option<String>) -> Result<(), CryptoError> {
    if let Some(value) = value {
        check_length(value.as_bytes())?;
    }
    Ok(())
}
fn read_text(value: &[u8]) -> Result<&str, CryptoError> {
    check_length(value)?;
    core::str::from_utf8(value).map_err(|_| CryptoError::PRIMITIVE_INVALID_ENCODING)
}
fn read_optional_text(value: Option<&[u8]>) -> Result<Option<&str>, CryptoError> {
    value.map(read_text).transpose()
}

// All copies are installed in their final clearing owner before allocation.
fn copy_into(output: &mut crypto_proto::SecretBytes, value: &[u8]) -> Result<(), CryptoError> {
    check_length(value)?;
    if !output.is_empty() {
        return Err(CryptoError::BACKEND_INVALID_STATE);
    }
    output
        .extend_from_slice(value)
        .map_err(|_| CryptoError::BACKEND_INTERNAL)
}
fn copy_optional_bytes(
    output: &mut Option<crypto_proto::SecretBytes>,
    value: Option<&str>,
) -> Result<(), CryptoError> {
    if output.is_some() {
        return Err(CryptoError::BACKEND_INVALID_STATE);
    }
    if let Some(value) = value {
        let field = output.get_or_insert_with(crypto_proto::SecretBytes::default);
        copy_into(field, value.as_bytes())?;
    }
    Ok(())
}
