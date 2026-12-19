// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Foundation

enum JwaConcatProvider {
  static func deriveSha256(
    sharedSecret: [UInt8],
    algorithmId: [UInt8],
    partyUInfo: [UInt8],
    partyVInfo: [UInt8],
    outputLength: Int
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    try ReallyMeJwaConcatKdf.validate(
      sharedSecret: sharedSecret,
      algorithmId: algorithmId,
      partyUInfo: partyUInfo,
      partyVInfo: partyVInfo,
      outputLength: outputLength
    )
    let sha256DigestLength = PrimitiveWidths.jwaConcatKdfSha256DigestLength
    let outputBits = outputLength * 8
    var otherInfo = try buildOtherInfo(
      algorithmId: algorithmId,
      partyUInfo: partyUInfo,
      partyVInfo: partyVInfo,
      outputBits: UInt32(outputBits)
    )
    let reps = (outputLength + sha256DigestLength - 1) / sha256DigestLength
    defer { ReallyMeCryptoMemory.bestEffortClear(&otherInfo) }
    var derived = [UInt8]()
    derived.reserveCapacity(outputLength)

    for counter in 1...reps {
      var hasher = SHA256()
      hasher.update(data: uint32be(UInt32(counter)))
      hasher.update(data: sharedSecret)
      hasher.update(data: otherInfo)
      let count = min(sha256DigestLength, outputLength - derived.count)
      derived.append(contentsOf: hasher.finalize().prefix(count))
    }
    return derived
  }

  private static func buildOtherInfo(
    algorithmId: [UInt8],
    partyUInfo: [UInt8],
    partyVInfo: [UInt8],
    outputBits: UInt32
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    var otherInfo = [UInt8]()
    otherInfo.reserveCapacity(
      lengthPrefixedCapacity(algorithmId)
        + lengthPrefixedCapacity(partyUInfo)
        + lengthPrefixedCapacity(partyVInfo)
        + 4
    )
    try appendLengthPrefixed(algorithmId, to: &otherInfo)
    try appendLengthPrefixed(partyUInfo, to: &otherInfo)
    try appendLengthPrefixed(partyVInfo, to: &otherInfo)
    otherInfo.append(contentsOf: uint32be(outputBits))
    return otherInfo
  }

  private static func lengthPrefixedCapacity(_ bytes: [UInt8]) -> Int {
    4 + bytes.count
  }

  private static func appendLengthPrefixed(_ bytes: [UInt8], to output: inout [UInt8])
    throws(ReallyMeCryptoError)
  {
    guard let length = UInt32(exactly: bytes.count) else {
      throw ReallyMeCryptoError.invalidInput
    }
    output.append(contentsOf: uint32be(length))
    output.append(contentsOf: bytes)
  }

  private static func uint32be(_ value: UInt32) -> [UInt8] {
    [
      UInt8((value >> 24) & 0xff),
      UInt8((value >> 16) & 0xff),
      UInt8((value >> 8) & 0xff),
      UInt8(value & 0xff),
    ]
  }
}
