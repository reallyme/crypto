// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Parsed multikey material after multibase and multicodec validation.
struct ReallyMeMulticodecKeySpec: Sendable {
  let algorithm: ReallyMeMulticodecKeyAlgorithm
  let algorithmName: String
  let prefix: [UInt8]
  let expectedPublicKeyLength: Int?
}

public enum ReallyMeMulticodec {
  public static let publicKeyAlgorithms = ReallyMeMulticodecKeyAlgorithm.allCases

  public static func codecName(for algorithm: ReallyMeMulticodecKeyAlgorithm) -> String {
    algorithm.rawValue
  }

  public static func algorithmName(for algorithm: ReallyMeMulticodecKeyAlgorithm) -> String {
    spec(for: algorithm).algorithmName
  }

  public static func prefix(for algorithm: ReallyMeMulticodecKeyAlgorithm) -> [UInt8] {
    spec(for: algorithm).prefix
  }

  public static func expectedPublicKeyLength(for algorithm: ReallyMeMulticodecKeyAlgorithm) -> Int?
  {
    spec(for: algorithm).expectedPublicKeyLength
  }

  static func lookupPublicKeyPrefix(in bytes: [UInt8]) -> ReallyMeMulticodecKeySpec? {
    for algorithm in ReallyMeMulticodecKeyAlgorithm.allCases {
      let candidate = spec(for: algorithm)
      if bytes.starts(with: candidate.prefix) {
        return candidate
      }
    }
    return nil
  }
}
