// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use base64::{engine::general_purpose::STANDARD, Engine};
use buffa::json_helpers::ProtoBytesJson;
use serde::ser::Error;
use zeroize::Zeroizing;

use super::{PrivateBytes, SecretBytes};
use crate::deserialize_sensitive::deserialize_bytes;
use crate::error_types::CryptoError;

// The generated private-key field selects this policy by type. Refuse before
// inspecting the input or asking the serializer to allocate output.
impl ProtoBytesJson for PrivateBytes {
    fn serialize_json<S: serde::Serializer>(
        _value: &[u8],
        _serializer: S,
    ) -> Result<S::Ok, S::Error> {
        Err(S::Error::custom(CryptoError::PROVIDER_ACCESS_DENIED))
    }

    fn deserialize_json<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        deserialize_bytes(deserializer).map(Self)
    }
}

impl ProtoBytesJson for SecretBytes {
    fn serialize_json<S: serde::Serializer>(
        value: &[u8],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        // Buffa streams via collect_str, whose serializer fallback can allocate
        // an unguarded String. Keep the padded representation in wipe-owned storage.
        let capacity = base64::encoded_len(value.len(), true)
            .ok_or_else(|| S::Error::custom(CryptoError::PRIMITIVE_INVALID_LENGTH))?;
        let mut encoded = Zeroizing::new(Vec::new());
        encoded
            .try_reserve_exact(capacity)
            .map_err(|_| S::Error::custom(CryptoError::BACKEND_INTERNAL))?;
        encoded.resize(capacity, 0);
        let length = STANDARD
            .encode_slice(value, &mut encoded)
            .map_err(|_| S::Error::custom(CryptoError::BACKEND_INTERNAL))?;
        let bytes = encoded
            .get(..length)
            .ok_or_else(|| S::Error::custom(CryptoError::BACKEND_INTERNAL))?;
        let text = core::str::from_utf8(bytes)
            .map_err(|_| S::Error::custom(CryptoError::BACKEND_INTERNAL))?;
        serializer.serialize_str(text)
    }

    fn deserialize_json<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        deserialize_bytes(deserializer).map(Self)
    }
}
