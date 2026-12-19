// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! RFC 7517 syntax over schema-owned, clearing admission storage.

use std::fmt;

use buffa::json_helpers::ProtoStringJson;
use crypto_proto::{
    generated::proto::reallyme::crypto::v1::{PublicJwkJsonFields, PublicJwksJsonFields},
    SecretString,
};
use serde::{
    de::{Error as SerdeError, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};

use super::{BorrowedJwk, MAX_JWK_MEMBER_COUNT};
use crate::CryptoError;

// This is a parser adapter, not another wire record. Its value is immediately
// moved into a generated field or the bounded duplicate-member set.
struct Text(SecretString);
impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        SecretString::deserialize_json(deserializer).map(Self)
    }
}

// Reject wrong root/collection types without Serde formatting their received
// values into heap-backed diagnostics. Owned strings still need a wiping owner.
macro_rules! reject_scalar_values {
    () => {
        fn visit_str<E: SerdeError>(self, _: &str) -> Result<Self::Value, E> {
            Err(E::custom(CryptoError::PRIMITIVE_MALFORMED_JSON))
        }
        fn visit_string<E: SerdeError>(self, value: String) -> Result<Self::Value, E> {
            let _value = zeroize::Zeroizing::new(value);
            Err(E::custom(CryptoError::PRIMITIVE_MALFORMED_JSON))
        }
        fn visit_bool<E: SerdeError>(self, value: bool) -> Result<Self::Value, E> {
            let _value = zeroize::Zeroizing::new(value);
            Err(E::custom(CryptoError::PRIMITIVE_MALFORMED_JSON))
        }
        fn visit_i64<E: SerdeError>(self, value: i64) -> Result<Self::Value, E> {
            let _value = zeroize::Zeroizing::new(value);
            Err(E::custom(CryptoError::PRIMITIVE_MALFORMED_JSON))
        }
        fn visit_u64<E: SerdeError>(self, value: u64) -> Result<Self::Value, E> {
            let _value = zeroize::Zeroizing::new(value);
            Err(E::custom(CryptoError::PRIMITIVE_MALFORMED_JSON))
        }
        fn visit_f64<E: SerdeError>(self, value: f64) -> Result<Self::Value, E> {
            let _value = zeroize::Zeroizing::new(value);
            Err(E::custom(CryptoError::PRIMITIVE_MALFORMED_JSON))
        }
        fn visit_unit<E: SerdeError>(self) -> Result<Self::Value, E> {
            Err(E::custom(CryptoError::PRIMITIVE_MALFORMED_JSON))
        }
    };
}

// Track decoded names before reading values so escaped spellings and ignored
// extensions cannot bypass the schema limit or hide duplicate members.
fn member_names<E: SerdeError>() -> Result<Vec<SecretString>, E> {
    let mut names = Vec::new();
    names
        .try_reserve_exact(MAX_JWK_MEMBER_COUNT)
        .map_err(|_| E::custom(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED))?;
    Ok(names)
}

fn record_member<E: SerdeError>(
    names: &mut Vec<SecretString>,
    name: SecretString,
) -> Result<(), E> {
    if names.len() >= MAX_JWK_MEMBER_COUNT {
        return Err(E::custom(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED));
    }
    if names.contains(&name) {
        return Err(E::custom(CryptoError::PRIMITIVE_MALFORMED_JSON));
    }
    names.push(name);
    Ok(())
}

const MAX_IGNORED_JSON_DEPTH: usize = 32;

// Zero-allocation validating visitor for ignored extension members. Rejects
// non-finite numbers and excessive nesting without building a heap DOM tree.
struct IgnoredJsonValue {
    depth: usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for IgnoredJsonValue {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for IgnoredJsonValue {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded JSON value")
    }

    fn visit_bool<E: SerdeError>(self, _v: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: SerdeError>(self, _v: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: SerdeError>(self, _v: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: SerdeError>(self, v: f64) -> Result<(), E> {
        if v.is_finite() {
            Ok(())
        } else {
            Err(E::custom(CryptoError::PRIMITIVE_MALFORMED_JSON))
        }
    }

    fn visit_str<E: SerdeError>(self, _v: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_string<E: SerdeError>(self, value: String) -> Result<(), E> {
        let _value = zeroize::Zeroizing::new(value);
        Ok(())
    }

    fn visit_unit<E: SerdeError>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_none<E: SerdeError>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let next_depth = self
            .depth
            .checked_add(1)
            .filter(|&d| d <= MAX_IGNORED_JSON_DEPTH)
            .ok_or_else(|| A::Error::custom(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED))?;
        while seq
            .next_element_seed(IgnoredJsonValue { depth: next_depth })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let next_depth = self
            .depth
            .checked_add(1)
            .filter(|&d| d <= MAX_IGNORED_JSON_DEPTH)
            .ok_or_else(|| M::Error::custom(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED))?;
        while map
            .next_key_seed(IgnoredJsonValue { depth: next_depth })?
            .is_some()
        {
            map.next_value_seed(IgnoredJsonValue { depth: next_depth })?;
        }
        Ok(())
    }
}

pub(super) struct JwkVisitor {
    pub(super) expected: Option<&'static str>,
}
impl<'de> Visitor<'de> for JwkVisitor {
    type Value = PublicJwkJsonFields;
    reject_scalar_values!();
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a public JWK object")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<PublicJwkJsonFields, M::Error> {
        let mut fields = PublicJwkJsonFields::default();
        let mut seen = member_names::<M::Error>()?;
        while let Some(Text(name)) = map.next_key::<Text>()? {
            if super::is_private_member(&name) {
                // Reject before visiting even null or syntactically invalid
                // values. Private material must never enter an admission tree.
                return Err(M::Error::custom(CryptoError::PRIMITIVE_INVALID_PARAMETER));
            }
            let target = super::jwk_member(&mut fields, name.as_str());
            let is_extension = name.starts_with(super::JWK_EXTENSION_PREFIX);
            record_member::<M::Error>(&mut seen, name)?;
            if let Some((slot, optional)) = target {
                *slot = if optional {
                    map.next_value::<Option<Text>>()
                        .map_err(|_| M::Error::custom(CryptoError::PRIMITIVE_MALFORMED_JSON))?
                        .map(|value| value.0)
                } else {
                    Some(
                        map.next_value::<Text>()
                            .map_err(|_| M::Error::custom(CryptoError::PRIMITIVE_MALFORMED_JSON))?
                            .0,
                    )
                };
            } else if is_extension {
                // Validate and skip extension values without allocating a heap DOM tree.
                map.next_value_seed(IgnoredJsonValue { depth: 0 })
                    .map_err(|_| M::Error::custom(CryptoError::PRIMITIVE_MALFORMED_JSON))?;
            } else {
                // Reject disallowed unknown member names before reading their value.
                return Err(M::Error::custom(CryptoError::PRIMITIVE_MALFORMED_JSON));
            }
        }
        validate(&fields, &seen, self.expected).map_err(M::Error::custom)?;
        Ok(fields)
    }
}

fn validate<'a>(
    fields: &'a PublicJwkJsonFields,
    names: &[SecretString],
    expected: Option<&str>,
) -> Result<BorrowedJwk<'a>, CryptoError> {
    let kty = fields
        .kty
        .as_deref()
        .ok_or(CryptoError::PRIMITIVE_MALFORMED_JSON)?;
    if expected.is_some_and(|expected| expected != kty) {
        return Err(CryptoError::PRIMITIVE_INVALID_PARAMETER);
    }
    let allowed = super::jwk_members(kty).ok_or(CryptoError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
    if names.iter().any(|name| {
        !allowed.contains(&name.as_str()) && !name.starts_with(super::JWK_EXTENSION_PREFIX)
    }) {
        return Err(CryptoError::PRIMITIVE_MALFORMED_JSON);
    }
    BorrowedJwk::project(fields)
}

// A seed is invoked only when another element exists. This permits exactly
// the limit without parsing, allocating or retaining a surplus key.
struct NextKey {
    count: usize,
}
impl<'de> serde::de::DeserializeSeed<'de> for NextKey {
    type Value = PublicJwkJsonFields;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        let next = self
            .count
            .checked_add(1)
            .ok_or_else(|| D::Error::custom(CryptoError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED))?;
        super::Jwks::check_count(next).map_err(D::Error::custom)?;
        deserializer.deserialize_map(JwkVisitor { expected: None })
    }
}

struct Keys(PublicJwksJsonFields);
impl<'de> Deserialize<'de> for Keys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = PublicJwksJsonFields;
            reject_scalar_values!();
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array of public JWKs")
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut fields = PublicJwksJsonFields::default();
                while let Some(value) = sequence.next_element_seed(NextKey {
                    count: fields.keys.len(),
                })? {
                    fields.keys.push(value);
                }
                Ok(fields)
            }
        }
        deserializer.deserialize_any(KeyVisitor).map(Self)
    }
}

pub(super) struct SetVisitor;
impl<'de> Visitor<'de> for SetVisitor {
    type Value = PublicJwksJsonFields;
    reject_scalar_values!();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a public JWKS object")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut set = None;
        let mut seen = member_names::<M::Error>()?;
        while let Some(Text(name)) = map.next_key::<Text>()? {
            let is_keys = name.as_str() == super::JWKS_MEMBER;
            record_member::<M::Error>(&mut seen, name)?;
            if is_keys {
                set = Some(map.next_value::<Keys>()?.0);
            } else {
                map.next_value_seed(IgnoredJsonValue { depth: 0 })
                    .map_err(|_| M::Error::custom(CryptoError::PRIMITIVE_MALFORMED_JSON))?;
            }
        }
        set.ok_or_else(|| M::Error::custom(CryptoError::PRIMITIVE_MALFORMED_JSON))
    }
}
