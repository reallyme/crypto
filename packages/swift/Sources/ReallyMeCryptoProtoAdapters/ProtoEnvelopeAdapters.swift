// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import ReallyMeCrypto
import ReallyMeCryptoProto

extension ReallyMeCryptoProtoAdapters {
  static func checkedVerification(
    _ value: ReallyMeProtoCryptoVerificationResult
  ) throws(ReallyMeCryptoError) -> ReallyMeProtoCryptoVerificationResult {
    guard value.unknownFields.data.isEmpty, value.hasAlgorithm,
      value.algorithm.unknownFields.data.isEmpty, declaredIdentifier(value.algorithm)
    else {
      throw ReallyMeCryptoError.invalidInput
    }
    guard consistentVerification(value), !value.hasError || validatedWireError(value.error) != nil
    else {
      throw ReallyMeCryptoError.invalidInput
    }
    return value
  }

  private static func validateCapability(
    algorithm: ReallyMeProtoCryptoAlgorithmIdentifier,
    family: ReallyMeProtoCryptoAlgorithmFamily,
    status: ReallyMeProtoCryptoProviderSupportStatus
  ) throws(ReallyMeCryptoError) {
    guard algorithm.unknownFields.data.isEmpty, declaredIdentifier(algorithm),
      matchesFamily(algorithm, family), status != .unspecified
    else {
      throw ReallyMeCryptoError.invalidInput
    }
    if case .UNRECOGNIZED = status { throw ReallyMeCryptoError.invalidInput }
  }

  static func checkedCapabilities(
    _ value: ReallyMeProtoCryptoProviderCapabilitySet
  ) throws(ReallyMeCryptoError) -> ReallyMeProtoCryptoProviderCapabilitySet {
    for capability in value.capabilities {
      try validateCapability(
        algorithm: capability.algorithm, family: capability.family, status: capability.status)
    }
    return value
  }
}
