// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

internal enum ReallyMeX25519Identity {
  private static let publicKeyLength = CurveWidths.x25519PublicKeyLength
  private static let fieldPrimeLowByte: UInt8 = 0xed
  private static let fieldPrimeHighByte: UInt8 = 0x7f
  private static let canonicalLowOrderPoints: [[UInt8]] = [
    [UInt8](repeating: 0x00, count: 32),
    [0x01] + [UInt8](repeating: 0x00, count: 31),
    [
      0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae,
      0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
      0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd,
      0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
    ],
    [
      0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24,
      0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
      0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86,
      0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
    ],
    [0xec] + [UInt8](repeating: 0xff, count: 30) + [0x7f],
  ]

  internal static func isCanonical(_ publicKey: [UInt8]) -> Bool {
    guard publicKey.count == publicKeyLength,
      publicKey[31] <= fieldPrimeHighByte
    else {
      return false
    }
    // The agreement primitive accepts non-canonical u-coordinates. JWK and
    // multikey identities reject p through 2^255-1 as aliases and reject
    // non-contributory low-order points.
    let canonical =
      publicKey[31] != fieldPrimeHighByte
      || publicKey[1..<31].contains(where: { $0 != 0xff })
      || publicKey[0] < fieldPrimeLowByte
    return canonical && !canonicalLowOrderPoints.contains(publicKey)
  }
}
