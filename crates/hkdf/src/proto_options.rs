// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected adapters for the existing HKDF inputs and fixed domain profile.

use crate::{
    DeriveRequest, DomainKeyPurpose, DomainTag, HkdfInfo, HkdfInputKeyMaterial, HkdfSalt,
    HkdfSha384Prk, HkdfSuite, HKDF_SHA384_MAX_OUTPUT_LENGTH, HKDF_SHA384_PRK_LENGTH,
};
use buffa::{EnumValue, MessageField};
use crypto_core::CryptoError;
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    CryptoHkdfDeriveInputs, CryptoHkdfDomainKey32Request, CryptoHkdfDomainTag,
    CryptoHkdfExpandSha384Request, CryptoHkdfExtractSha384Request, CryptoHkdfExtractSha384Result,
    CryptoHkdfSuiteIdentifier, HkdfDomainKeyPurpose as ProtoPurpose,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("gen/convert_domain_key_purpose.rs");
include!("gen/input_owners.rs");

impl TryFrom<&CryptoHkdfDomainTag> for DomainTag {
    type Error = CryptoError;
    fn try_from(value: &CryptoHkdfDomainTag) -> Result<Self, Self::Error> {
        Self::from_slice(&value.value)
    }
}
impl TryFrom<&DomainTag> for CryptoHkdfDomainTag {
    type Error = CryptoError;
    fn try_from(value: &DomainTag) -> Result<Self, Self::Error> {
        DomainTag::validate(value.as_bytes())?;
        Ok(Self {
            value: crypto_proto::SecretBytes::try_from_slice(value.as_bytes())?,
        })
    }
}

impl TryFrom<&CryptoHkdfDeriveInputs> for HkdfDeriveInputs {
    type Error = CryptoError;
    fn try_from(value: &CryptoHkdfDeriveInputs) -> Result<Self, Self::Error> {
        let suite = HkdfSuite::try_from(
            value
                .suite
                .as_option()
                .ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?,
        )?;
        Ok(Self {
            suite,
            ikm: read_ikm(&value.input_key_material)?,
            salt: read_salt(value.salt.as_deref())?,
            info: read_info(&value.info)?,
        })
    }
}
impl TryFrom<&DeriveRequest<'_>> for CryptoHkdfDeriveInputs {
    type Error = CryptoError;
    // Establish the clearing owner before copying secret/context fields.
    #[allow(clippy::field_reassign_with_default)]
    fn try_from(value: &DeriveRequest<'_>) -> Result<Self, Self::Error> {
        value.ikm.validate()?;
        check_length(value.ikm.as_bytes())?;
        value.info.validate()?;
        check_length(value.info.as_bytes())?;
        if let Some(salt) = value.salt {
            salt.validate()?;
            check_length(salt.as_bytes())?;
        }
        let mut output = Self::default();
        output.suite = MessageField::some(CryptoHkdfSuiteIdentifier::from(value.suite));
        output.input_key_material =
            crypto_proto::SecretBytes::try_from_slice(value.ikm.as_bytes())?;
        output.salt = value
            .salt
            .map(|salt| crypto_proto::SecretBytes::try_from_slice(salt.as_bytes()))
            .transpose()?;
        output.info = crypto_proto::SecretBytes::try_from_slice(value.info.as_bytes())?;
        Ok(output)
    }
}

impl TryFrom<&CryptoHkdfExtractSha384Request> for HkdfExtractSha384Inputs {
    type Error = CryptoError;
    fn try_from(value: &CryptoHkdfExtractSha384Request) -> Result<Self, Self::Error> {
        Ok(Self {
            ikm: read_ikm(&value.input_key_material)?,
            salt: read_salt(value.salt.as_deref())?,
        })
    }
}
impl TryFrom<&HkdfSha384Prk> for CryptoHkdfExtractSha384Result {
    type Error = CryptoError;
    fn try_from(value: &HkdfSha384Prk) -> Result<Self, Self::Error> {
        value.validate()?;
        Ok(Self {
            pseudorandom_key: crypto_proto::SecretBytes::try_from_slice(value.as_bytes())?,
        })
    }
}

impl<const N: usize> TryFrom<&CryptoHkdfExpandSha384Request> for HkdfExpandSha384Inputs<N> {
    type Error = CryptoError;
    fn try_from(value: &CryptoHkdfExpandSha384Request) -> Result<Self, Self::Error> {
        let length = usize::try_from(value.output_length)
            .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
        if length != N || N == 0 || N > HKDF_SHA384_MAX_OUTPUT_LENGTH {
            return Err(CryptoError::PRIMITIVE_INVALID_LENGTH);
        }
        if value.pseudorandom_key.len() != HKDF_SHA384_PRK_LENGTH {
            return Err(CryptoError::PRIMITIVE_INVALID_KEY);
        }
        // Copy directly through the final clearing owner, never a raw PRK local.
        let mut prk = HkdfSha384Prk::from_array([0; HKDF_SHA384_PRK_LENGTH]);
        prk.as_mut_bytes().copy_from_slice(&value.pseudorandom_key);
        Ok(Self {
            prk,
            info: read_info(&value.info)?,
        })
    }
}
impl<const N: usize> TryFrom<&HkdfExpandSha384Inputs<N>> for CryptoHkdfExpandSha384Request {
    type Error = CryptoError;
    // Establish the clearing owner before copying secret/context fields.
    #[allow(clippy::field_reassign_with_default)]
    fn try_from(value: &HkdfExpandSha384Inputs<N>) -> Result<Self, Self::Error> {
        value.prk.validate()?;
        value.info.validate()?;
        check_length(value.info.as_bytes())?;
        let output_length = u32::try_from(N).map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
        let mut output = Self::default();
        output.output_length = output_length;
        output.pseudorandom_key = crypto_proto::SecretBytes::try_from_slice(value.prk.as_bytes())?;
        output.info = crypto_proto::SecretBytes::try_from_slice(value.info.as_bytes())?;
        Ok(output)
    }
}

impl TryFrom<&CryptoHkdfDomainKey32Request> for HkdfDomainKey32Inputs {
    type Error = CryptoError;
    fn try_from(value: &CryptoHkdfDomainKey32Request) -> Result<Self, Self::Error> {
        let purpose = DomainKeyPurpose::try_from(value.purpose)?;
        let domain_tag = DomainTag::try_from(
            value
                .domain_tag
                .as_option()
                .ok_or(CryptoError::PRIMITIVE_INVALID_PARAMETER)?,
        )?;
        Ok(Self {
            ikm: read_ikm(&value.input_key_material)?,
            salt: read_salt(value.salt.as_deref())?,
            purpose,
            domain_tag,
        })
    }
}
fn check_length(bytes: &[u8]) -> Result<(), CryptoError> {
    u32::try_from(bytes.len())
        .map(|_| ())
        .map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)
}
fn read_ikm(bytes: &[u8]) -> Result<HkdfInputKeyMaterial, CryptoError> {
    if bytes.is_empty() {
        return Err(CryptoError::PRIMITIVE_INVALID_KEY);
    }
    check_length(bytes)?;
    HkdfInputKeyMaterial::from_slice(bytes)
}

impl TryFrom<&HkdfExtractSha384Inputs> for CryptoHkdfExtractSha384Request {
    type Error = CryptoError;
    // Establish the clearing owner before copying secret/context fields.
    #[allow(clippy::field_reassign_with_default)]
    fn try_from(value: &HkdfExtractSha384Inputs) -> Result<Self, Self::Error> {
        value.ikm.validate()?;
        check_length(value.ikm.as_bytes())?;
        if let Some(salt) = &value.salt {
            salt.validate()?;
            check_length(salt.as_bytes())?;
        }
        let mut output = Self::default();
        output.input_key_material =
            crypto_proto::SecretBytes::try_from_slice(value.ikm.as_bytes())?;
        output.salt = value
            .salt
            .as_ref()
            .map(|salt| crypto_proto::SecretBytes::try_from_slice(salt.as_bytes()))
            .transpose()?;
        Ok(output)
    }
}
impl TryFrom<&HkdfDomainKey32Inputs> for CryptoHkdfDomainKey32Request {
    type Error = CryptoError;
    // Establish the clearing owner before copying secret/context fields.
    #[allow(clippy::field_reassign_with_default)]
    fn try_from(value: &HkdfDomainKey32Inputs) -> Result<Self, Self::Error> {
        value.ikm.validate()?;
        check_length(value.ikm.as_bytes())?;
        if let Some(salt) = &value.salt {
            salt.validate()?;
            check_length(salt.as_bytes())?;
        }
        let mut output = Self::default();
        output.input_key_material =
            crypto_proto::SecretBytes::try_from_slice(value.ikm.as_bytes())?;
        output.salt = value
            .salt
            .as_ref()
            .map(|salt| crypto_proto::SecretBytes::try_from_slice(salt.as_bytes()))
            .transpose()?;
        output.purpose = ProtoPurpose::from(value.purpose).into();
        output.domain_tag = MessageField::some(CryptoHkdfDomainTag::try_from(&value.domain_tag)?);
        Ok(output)
    }
}

fn read_salt(value: Option<&[u8]>) -> Result<Option<HkdfSalt>, CryptoError> {
    value
        .map(|bytes| {
            check_length(bytes)?;
            HkdfSalt::from_slice(bytes)
        })
        .transpose()
}
fn read_info(value: &[u8]) -> Result<HkdfInfo, CryptoError> {
    check_length(value)?;
    HkdfInfo::from_slice(value)
}
