// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clearing storage for protobuf JSON byte decoding.

use buffa::json_helpers::bytes;
use serde::de::{EnumAccess, Error as SerdeError, MapAccess, SeqAccess, Visitor};
use serde::Deserializer;
use zeroize::{Zeroize, Zeroizing};

use crate::error_types::CryptoError;

// Discard the decoder diagnostic without formatting or allocating it. Only
// the schema reason may cross the protected-field boundary.
#[derive(Debug, thiserror::Error)]
#[error("invalid encoded bytes")]
struct InvalidEncoding;

impl SerdeError for InvalidEncoding {
    fn custom<T: core::fmt::Display>(_: T) -> Self {
        Self
    }
}

fn decode_into(value: &str, output: &mut [u8]) -> Result<usize, CryptoError> {
    bytes::decode_into::<InvalidEncoding>(value, output).map_err(|_| {
        // Buffa may have written a valid prefix before finding an invalid suffix.
        output.zeroize();
        CryptoError::PRIMITIVE_INVALID_ENCODING
    })
}

fn decode_bytes(value: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let capacity = bytes::max_decoded_len(value);
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(capacity)
        .map_err(|_| CryptoError::BACKEND_INTERNAL)?;
    output.resize(capacity, 0);
    let length = decode_into(value, output.as_mut_slice())?;
    output
        .get_mut(length..)
        .ok_or(CryptoError::PRIMITIVE_INVALID_LENGTH)?
        .zeroize();
    output.truncate(length);
    Ok(output)
}

struct BytesVisitor;

impl<'de> Visitor<'de> for BytesVisitor {
    type Value = Zeroizing<Vec<u8>>;

    fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("a base64-encoded string, or null")
    }

    fn visit_unit<E: SerdeError>(self) -> Result<Self::Value, E> {
        Ok(Zeroizing::new(Vec::new()))
    }

    fn visit_str<E: SerdeError>(self, value: &str) -> Result<Self::Value, E> {
        decode_bytes(value).map_err(E::custom)
    }

    fn visit_string<E: SerdeError>(self, value: String) -> Result<Self::Value, E> {
        // Owned strings may contain unescaped confidential text. Borrowed
        // deserializer input remains borrowed and is not copied or modified.
        let value = Zeroizing::new(value);
        decode_bytes(value.as_str()).map_err(E::custom)
    }

    fn visit_bool<E: SerdeError>(self, _value: bool) -> Result<Self::Value, E> {
        Err(E::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER))
    }

    fn visit_i64<E: SerdeError>(self, _value: i64) -> Result<Self::Value, E> {
        Err(E::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER))
    }

    fn visit_u64<E: SerdeError>(self, _value: u64) -> Result<Self::Value, E> {
        Err(E::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER))
    }

    fn visit_i128<E: SerdeError>(self, _value: i128) -> Result<Self::Value, E> {
        Err(E::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER))
    }

    fn visit_u128<E: SerdeError>(self, _value: u128) -> Result<Self::Value, E> {
        Err(E::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER))
    }

    fn visit_f64<E: SerdeError>(self, _value: f64) -> Result<Self::Value, E> {
        Err(E::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER))
    }

    fn visit_char<E: SerdeError>(self, _value: char) -> Result<Self::Value, E> {
        Err(E::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER))
    }

    fn visit_bytes<E: SerdeError>(self, _value: &[u8]) -> Result<Self::Value, E> {
        Err(E::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER))
    }

    fn visit_byte_buf<E: SerdeError>(self, value: Vec<u8>) -> Result<Self::Value, E> {
        let _value = Zeroizing::new(value);
        Err(E::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER))
    }

    fn visit_none<E: SerdeError>(self) -> Result<Self::Value, E> {
        Err(E::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER))
    }

    fn visit_some<D: Deserializer<'de>>(self, _value: D) -> Result<Self::Value, D::Error> {
        Err(D::Error::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER))
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(
        self,
        _value: D,
    ) -> Result<Self::Value, D::Error> {
        Err(D::Error::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, _value: A) -> Result<Self::Value, A::Error> {
        Err(A::Error::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER))
    }

    fn visit_map<A: MapAccess<'de>>(self, _value: A) -> Result<Self::Value, A::Error> {
        Err(A::Error::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER))
    }

    fn visit_enum<A: EnumAccess<'de>>(self, _value: A) -> Result<Self::Value, A::Error> {
        Err(A::Error::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER))
    }
}

pub(crate) fn deserialize_bytes<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<Vec<u8>>, D::Error> {
    deserializer.deserialize_any(BytesVisitor)
}

#[cfg(test)]
#[path = "deserialize_sensitive_tests.rs"]
mod tests;
