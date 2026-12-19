// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCrypto
import ReallyMeCryptoProto
import SwiftProtobuf

extension ReallyMeCryptoProtoAdapters {
  public static func verificationResultToProto(
    algorithm: ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier,
    valid: Bool
  ) throws(ReallyMeCryptoError) -> ReallyMeCryptoProto.ReallyMeProtoCryptoVerificationResult {
    guard declaredIdentifier(algorithm) else { throw ReallyMeCryptoError.invalidInput }
    var proto = ReallyMeCryptoProto.ReallyMeProtoCryptoVerificationResult()
    proto.algorithm = algorithm
    proto.status = valid ? .valid : .invalid
    return proto
  }

  public static func verificationErrorToProto(
    algorithm: ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier,
    error: ReallyMeCryptoError
  ) throws(ReallyMeCryptoError) -> ReallyMeCryptoProto.ReallyMeProtoCryptoVerificationResult {
    guard declaredIdentifier(algorithm) else { throw ReallyMeCryptoError.invalidInput }
    var proto = ReallyMeCryptoProto.ReallyMeProtoCryptoVerificationResult()
    proto.algorithm = algorithm
    proto.status = .error
    proto.error = toProto(error)
    return proto
  }

  public static func verificationResultToProtoBytes(
    _ value: ReallyMeCryptoProto.ReallyMeProtoCryptoVerificationResult
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    try validateVerification(value)
    return try checkedProtoBytes(serialized(value))
  }

  public static func verificationResult(fromProtoBytes bytes: [UInt8]) throws(ReallyMeCryptoError)
    -> ReallyMeCryptoProto.ReallyMeProtoCryptoVerificationResult
  {
    do {
      let value = try ReallyMeProtoCryptoVerificationResult(
        serializedBytes: try checkedProtoBytes(bytes))
      try validateVerification(value)
      return value
    } catch {
      throw ReallyMeCryptoError.invalidInput
    }
  }

  private static func validateVerification(
    _ value: ReallyMeCryptoProto.ReallyMeProtoCryptoVerificationResult
  ) throws(ReallyMeCryptoError) {
    guard value.hasAlgorithm, declaredIdentifier(value.algorithm) else {
      throw ReallyMeCryptoError.invalidInput
    }
    guard consistentVerification(value), !value.hasError || validatedWireError(value.error) != nil else {
      throw ReallyMeCryptoError.invalidInput
    }
  }

  private static func validateCapability(
    algorithm: ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier,
    family: ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmFamily,
    status: ReallyMeCryptoProto.ReallyMeProtoCryptoProviderSupportStatus
  ) throws(ReallyMeCryptoError) {
    guard declaredIdentifier(algorithm), matchesFamily(algorithm, family), status != .unspecified else {
      throw ReallyMeCryptoError.invalidInput
    }
    if case .UNRECOGNIZED = status { throw ReallyMeCryptoError.invalidInput }
  }

  private static func validateCapabilities(
    _ value: ReallyMeProtoCryptoProviderCapabilitySet
  ) throws(ReallyMeCryptoError) {
    for capability in value.capabilities {
      try validateCapability(
        algorithm: capability.algorithm, family: capability.family, status: capability.status)
    }
  }

  public static func providerCapabilitySetToProtoBytes(
    _ value: ReallyMeProtoCryptoProviderCapabilitySet
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    try validateCapabilities(value)
    return try checkedProtoBytes(serialized(value))
  }

  public static func providerCapabilitySet(fromProtoBytes bytes: [UInt8])
    throws(ReallyMeCryptoError) -> ReallyMeProtoCryptoProviderCapabilitySet
  {
    let value: ReallyMeProtoCryptoProviderCapabilitySet = try decoded(bytes)
    try validateCapabilities(value)
    return value
  }
}
