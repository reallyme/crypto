// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Foundation

/// Each purpose binds its external handle prefix and Keychain namespace together.
struct SecureEnclaveHandleCodec: Sendable {
  let prefix: [UInt8]
  let tagLengths: ClosedRange<Int>
  let storagePrefix: [UInt8]

  func validate(_ tag: [UInt8]) throws(ReallyMeCryptoError) {
    guard tagLengths.contains(tag.count) else { throw ReallyMeCryptoError.invalidInput }
  }

  func encode(_ tag: [UInt8]) throws(ReallyMeCryptoError) -> [UInt8] {
    try validate(tag)
    return prefix + tag
  }

  func decode(_ handle: [UInt8]) throws(ReallyMeCryptoError) -> [UInt8] {
    // Bound the borrowed slice before allocating a copy of the external tag.
    let tag = handle.dropFirst(prefix.count)
    guard tagLengths.contains(tag.count), handle.starts(with: prefix) else {
      throw ReallyMeCryptoError.invalidInput
    }
    return Array(tag)
  }

  func storageTag(for tag: [UInt8]) -> [UInt8] {
    // Reusing a public tag for signing and agreement must select distinct keys.
    storagePrefix + Array(SHA256.hash(data: Data(tag)))
  }
}
