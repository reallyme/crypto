// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import BigInt
import Digest
import SwiftDilithium
import SwiftKyber

enum SwiftProviderProbe {
  static let compiledProviderNames: [String] = [
    "SwiftKyber",
    "SwiftDilithium",
    "BigInt",
    "Digest",
  ]
}
