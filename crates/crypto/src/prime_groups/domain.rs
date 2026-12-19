// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::parameters;

include!("../gen/operations/prime_group.rs");

pub(super) struct Domain {
    pub(in crate::prime_groups) p: &'static [u8],
    pub(in crate::prime_groups) q: &'static [u8],
    pub(in crate::prime_groups) generator: &'static [u8],
    pub(in crate::prime_groups) coefficients: Option<(&'static [u8], &'static [u8])>,
}
