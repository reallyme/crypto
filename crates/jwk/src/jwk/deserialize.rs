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

use super::{BorrowedJwk, Jwk, Jwks};
use crate::JwtError;

const MAX_JWK_MEMBER_COUNT: usize = 16;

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
            Err(E::custom(JwtError::PRIMITIVE_MALFORMED_JSON))
        }
        fn visit_string<E: SerdeError>(self, value: String) -> Result<Self::Value, E> {
            let _value = zeroize::Zeroizing::new(value);
            Err(E::custom(JwtError::PRIMITIVE_MALFORMED_JSON))
        }
        fn visit_bool<E: SerdeError>(self, value: bool) -> Result<Self::Value, E> {
            let _value = zeroize::Zeroizing::new(value);
            Err(E::custom(JwtError::PRIMITIVE_MALFORMED_JSON))
        }
        fn visit_i64<E: SerdeError>(self, value: i64) -> Result<Self::Value, E> {
            let _value = zeroize::Zeroizing::new(value);
            Err(E::custom(JwtError::PRIMITIVE_MALFORMED_JSON))
        }
        fn visit_u64<E: SerdeError>(self, value: u64) -> Result<Self::Value, E> {
            let _value = zeroize::Zeroizing::new(value);
            Err(E::custom(JwtError::PRIMITIVE_MALFORMED_JSON))
        }
        fn visit_f64<E: SerdeError>(self, value: f64) -> Result<Self::Value, E> {
            let _value = zeroize::Zeroizing::new(value);
            Err(E::custom(JwtError::PRIMITIVE_MALFORMED_JSON))
        }
        fn visit_unit<E: SerdeError>(self) -> Result<Self::Value, E> {
            Err(E::custom(JwtError::PRIMITIVE_MALFORMED_JSON))
        }
    };
}

struct JwkVisitor {
    expected: Option<&'static str>,
}
impl<'de> Visitor<'de> for JwkVisitor {
    type Value = PublicJwkJsonFields;
    reject_scalar_values!();
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a public JWK object")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<PublicJwkJsonFields, M::Error> {
        let mut fields = PublicJwkJsonFields::default();
        // The fixed member bound allows one fallible allocation. Keep the
        // guarded names in place until family validation is complete.
        let mut seen = Vec::new();
        seen.try_reserve_exact(MAX_JWK_MEMBER_COUNT)
            .map_err(|_| M::Error::custom(JwtError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED))?;
        while let Some(Text(name)) = map.next_key::<Text>()? {
            if seen.len() >= MAX_JWK_MEMBER_COUNT {
                return Err(M::Error::custom(
                    JwtError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED,
                ));
            }
            if super::is_private_member(&name) {
                // Reject before visiting even null or syntactically invalid
                // values. Private material must never enter an admission tree.
                return Err(M::Error::custom(JwtError::PRIMITIVE_INVALID_PARAMETER));
            }
            let target = super::jwk_member(&mut fields, name.as_str());
            if seen.contains(&name) {
                return Err(M::Error::custom(JwtError::PRIMITIVE_MALFORMED_JSON));
            }
            seen.push(name);
            if let Some((slot, optional)) = target {
                *slot = if optional {
                    map.next_value::<Option<Text>>()
                        .map_err(|_| M::Error::custom(JwtError::PRIMITIVE_MALFORMED_JSON))?
                        .map(|value| value.0)
                } else {
                    Some(
                        map.next_value::<Text>()
                            .map_err(|_| M::Error::custom(JwtError::PRIMITIVE_MALFORMED_JSON))?
                            .0,
                    )
                };
            } else {
                // Generated guarded WKT storage preserves JSON admission (also
                // rejecting nonfinite numbers), without an unprotected DOM or
                // partially retained extension strings on parse failure.
                let _value = map
                    .next_value::<buffa_types::sensitive::Value>()
                    .map_err(|_| M::Error::custom(JwtError::PRIMITIVE_MALFORMED_JSON))?;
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
) -> Result<BorrowedJwk<'a>, JwtError> {
    let kty = fields
        .kty
        .as_deref()
        .ok_or(JwtError::PRIMITIVE_MALFORMED_JSON)?;
    if expected.is_some_and(|expected| expected != kty) {
        return Err(JwtError::PRIMITIVE_INVALID_PARAMETER);
    }
    let allowed = super::jwk_members(kty).ok_or(JwtError::PROVIDER_UNSUPPORTED_ALGORITHM)?;
    if names
        .iter()
        .any(|name| !allowed.contains(&name.as_str()) && !name.starts_with("x-"))
    {
        return Err(JwtError::PRIMITIVE_MALFORMED_JSON);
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
        if self.count >= super::MAX_JWKS_KEYS {
            return Err(D::Error::custom(
                JwtError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED,
            ));
        }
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
impl<'de> Deserialize<'de> for Jwks {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SetVisitor;
        impl<'de> Visitor<'de> for SetVisitor {
            type Value = PublicJwksJsonFields;
            reject_scalar_values!();
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a public JWKS object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut set = None;
                while let Some(Text(name)) = map.next_key::<Text>()? {
                    if name.as_str() == super::JWKS_MEMBER {
                        if set.is_some() {
                            return Err(M::Error::custom(JwtError::PRIMITIVE_MALFORMED_JSON));
                        }
                        set = Some(map.next_value::<Keys>()?.0);
                    } else {
                        let _value = map.next_value::<buffa_types::sensitive::Value>()?;
                    }
                }
                set.ok_or_else(|| M::Error::custom(JwtError::PRIMITIVE_MALFORMED_JSON))
            }
        }
        let fields = deserializer.deserialize_any(SetVisitor)?;
        // The visitor has admitted every key before any native allocation.
        // Reserve once and keep each converted element in its clearing owner.
        let mut keys = Vec::new();
        keys.try_reserve_exact(fields.keys.len())
            .map_err(|_| D::Error::custom(JwtError::PRIMITIVE_RESOURCE_LIMIT_EXCEEDED))?;
        for key in &fields.keys {
            keys.push(
                BorrowedJwk::project(key)
                    .and_then(BorrowedJwk::into_native)
                    .map_err(D::Error::custom)?,
            );
        }
        Jwks::new(keys).map_err(D::Error::custom)
    }
}

pub(super) fn read_key<'de, D: Deserializer<'de>>(
    deserializer: D,
    expected: Option<&'static str>,
) -> Result<Jwk, D::Error> {
    let fields = deserializer.deserialize_any(JwkVisitor { expected })?;
    BorrowedJwk::project(&fields)
        .and_then(BorrowedJwk::into_native)
        .map_err(D::Error::custom)
}
