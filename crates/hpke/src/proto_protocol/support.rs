// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{CryptoError, HpkeComponentSupport};
use buffa::EnumValue;
use crypto_proto::generated::proto::reallyme::crypto::v1::HpkeComponentSupport as ProtoSupport;

use crate::{HpkeAeadId, HpkeKdfId, HpkeKemId};
use crypto_proto::generated::proto::reallyme::crypto::v1::{
    __buffa::oneof::crypto_hpke_component_capability::Component, CryptoHpkeComponentCapability,
    HpkeAeadId as ProtoAead, HpkeKdfId as ProtoKdf, HpkeKemId as ProtoKem,
};

include!("../gen/convert_support.rs");
