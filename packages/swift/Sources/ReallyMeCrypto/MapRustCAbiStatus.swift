// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

extension ReallyMeRustCAbiStatus {
  static func withAuthenticatedPlaintext(
    capacity: Int,
    open: (UnsafeMutableBufferPointer<UInt8>, inout Int) -> Int32
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    guard capacity >= 0 else {
      throw ReallyMeCryptoError.invalidInput
    }
    var plaintext = [UInt8](repeating: 0, count: capacity)
    defer { ReallyMeCryptoMemory.bestEffortClear(&plaintext) }
    var producedLength = 0
    let status = plaintext.withUnsafeMutableBufferPointer { buffer in
      open(buffer, &producedLength)
    }
    // Failure takes precedence over both fields written by the provider. Only
    // authenticated bytes may be copied into a caller-visible array.
    try throwIfError(status)
    // AEAD and Base HPKE append a fixed tag. Even a successful open must
    // produce exactly the ciphertext length less that tag, never a prefix.
    guard producedLength == plaintext.count else {
      throw ReallyMeCryptoError.providerFailure
    }
    // Transfer the authenticated allocation. Clearing a second reference
    // would trigger copy-on-write and wipe only the newly allocated copy.
    var authenticated = [UInt8]()
    swap(&plaintext, &authenticated)
    return authenticated
  }
}
