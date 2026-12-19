// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

extension ReallyMeCrypto {
  public func deriveSlhDsaKeyPair(
    _ algorithm: ReallyMeSignatureAlgorithm,
    skSeed: [UInt8],
    skPrf: [UInt8],
    pkSeed: [UInt8]
  ) throws(ReallyMeCryptoError) -> ReallyMeSignatureKeyPair {
    try Self.deriveSlhDsaKeyPair(
      algorithm,
      skSeed: skSeed,
      skPrf: skPrf,
      pkSeed: pkSeed,
      rustCAbiLibrary: requireRustCAbiLibrary()
    )
  }
}
