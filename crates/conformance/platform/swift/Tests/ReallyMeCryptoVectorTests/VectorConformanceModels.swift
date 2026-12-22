// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation

struct SwiftJwkSpec {
  let alg: String
  let crv: String
  let kty: String
  let keyUse: String
  let publicKeyLength: Int
}

struct ParsedJwk {
  let alg: String
  let publicKey: Data
}
