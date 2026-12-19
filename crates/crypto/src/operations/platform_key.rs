// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::OperationFamily;

#[cfg(feature = "operation-response")]
mod convert_proto_policy;

// Provider handles remain in the Apple or Android SDK. A descriptive
// operation must never authorize substitution of an exportable software key.
include!("../gen/operations/platform_key.rs");
