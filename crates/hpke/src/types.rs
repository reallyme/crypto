// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::constants::HPKE_MIN_PSK_LEN;
use crate::error::HpkeError;
use crate::identifiers::HpkeSuite;

include!("gen/psk_views.rs");
include!("gen/types_requests.rs");

include!("gen/exporter_owner.rs");
include!("gen/keypair_owner.rs");

#[cfg(feature = "backend-native")]
impl HpkeSenderExportOutput {
    pub(crate) fn new(encapsulated_key: Vec<u8>, exporter_secret: Zeroizing<Vec<u8>>) -> Self {
        Self {
            encapsulated_key,
            exporter_secret: HpkeExporterSecret::new(exporter_secret),
        }
    }
}

#[cfg(feature = "backend-native")]
impl HpkeExporterSecret {
    pub(crate) fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self { bytes }
    }
}

#[cfg(feature = "backend-native")]
impl HpkeKeyPair {
    pub(crate) fn new(public_key: Vec<u8>, private_key: HpkePrivateKeyBytes) -> Self {
        Self {
            public_key,
            private_key,
        }
    }
}

#[cfg(feature = "backend-native")]
impl HpkePrivateKeyBytes {
    pub(crate) fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self { bytes }
    }
}
