// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Security

// The native key type retains CryptoKit's hardware boundary, including for
// subsequent signing, decapsulation and device-bound key restoration.
func makeEnclaveKey<Key, E: Error>(
  _ policy: ReallyMeSecureEnclaveAccessControl,
  create: (SecAccessControl) throws(E) -> Key
) throws(ReallyMeCryptoError) -> Key {
  guard SecureEnclave.isAvailable else { throw .unsupportedPlatform }
  guard
    let protection = SecAccessControlCreateWithFlags(
      nil, policy.accessibility, policy.accessControlFlags, nil)
  else { throw .providerFailure }
  do {
    return try create(protection)
  } catch {
    throw .providerFailure
  }
}
