// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCrypto
import ReallyMeCryptoProto
import SwiftProtobuf

extension ReallyMeCryptoProtoAdapters {
  static func checkedProtoBytes(_ bytes: [UInt8]) throws(ReallyMeCryptoError) -> [UInt8] {
    guard bytes.count <= maxProtoMessageBytes else {
      throw ReallyMeCryptoError.invalidInput
    }
    return bytes
  }

  static func decoded<T: SwiftProtobuf.Message>(_ bytes: [UInt8]) throws(ReallyMeCryptoError) -> T {
    let checked = try checkedProtoBytes(bytes)
    do {
      return try T(serializedBytes: checked)
    } catch {
      throw ReallyMeCryptoError.invalidInput
    }
  }

  static func serialized<T: SwiftProtobuf.Message>(_ value: T) throws(ReallyMeCryptoError)
    -> [UInt8]
  {
    var bytes: [UInt8]
    do {
      bytes = try value.serializedBytes()
    } catch {
      throw ReallyMeCryptoError.providerFailure
    }
    guard bytes.count <= maxProtoMessageBytes else {
      ReallyMeCryptoMemory.bestEffortClear(&bytes)
      throw ReallyMeCryptoError.invalidInput
    }
    return bytes
  }

  static func keyPairToProto(
    algorithm: ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier,
    publicKey: [UInt8],
    secretKey: [UInt8]
  ) -> ReallyMeCryptoProto.ReallyMeProtoCryptoKeyPair {
    var proto = ReallyMeCryptoProto.ReallyMeProtoCryptoKeyPair()
    proto.algorithm = algorithm
    proto.publicKey = Data(publicKey)
    proto.secretKey = Data(secretKey)
    return proto
  }

  static func signatureAlgorithmIdentifierToProto(
    _ value: ReallyMeSignatureAlgorithm
  ) -> ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier {
    var algorithm = ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier()
    algorithm.signature = toProto(value)
    return algorithm
  }

  static func keyAgreementAlgorithmIdentifierToProto(
    _ value: ReallyMeKeyAgreementAlgorithm
  ) -> ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier {
    var algorithm = ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier()
    algorithm.keyAgreement = toProto(value)
    return algorithm
  }

  static func kemAlgorithmIdentifierToProto(
    _ value: ReallyMeKemAlgorithm
  ) -> ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier {
    var algorithm = ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier()
    algorithm.kem = toProto(value)
    return algorithm
  }

  static func hpkeSuiteIdentifierToProto(
    _ value: ReallyMeHpkeSuite
  ) -> ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier {
    var algorithm = ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier()
    algorithm.hpkeSuite = toProto(value)
    return algorithm
  }

  static func signatureAlgorithm(
    fromIdentifier value: ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier,
    isPresent: Bool
  ) throws(ReallyMeCryptoError) -> ReallyMeSignatureAlgorithm {
    guard isPresent, value.unknownFields.data.isEmpty else {
      throw ReallyMeCryptoError.invalidInput
    }
    guard case .signature(let signature)? = value.algorithm else {
      throw ReallyMeCryptoError.invalidInput
    }
    return try fromProto(signature)
  }

  static func keyAgreementAlgorithm(
    fromIdentifier value: ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier,
    isPresent: Bool
  ) throws(ReallyMeCryptoError) -> ReallyMeKeyAgreementAlgorithm {
    guard isPresent, value.unknownFields.data.isEmpty else {
      throw ReallyMeCryptoError.invalidInput
    }
    guard case .keyAgreement(let keyAgreement)? = value.algorithm else {
      throw ReallyMeCryptoError.invalidInput
    }
    return try fromProto(keyAgreement)
  }

  static func kemAlgorithm(
    fromIdentifier value: ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier,
    isPresent: Bool
  ) throws(ReallyMeCryptoError) -> ReallyMeKemAlgorithm {
    guard isPresent, value.unknownFields.data.isEmpty else {
      throw ReallyMeCryptoError.invalidInput
    }
    guard case .kem(let kem)? = value.algorithm else {
      throw ReallyMeCryptoError.invalidInput
    }
    return try fromProto(kem)
  }

  static func hpkeSuite(
    fromIdentifier value: ReallyMeCryptoProto.ReallyMeProtoCryptoAlgorithmIdentifier,
    isPresent: Bool
  ) throws(ReallyMeCryptoError) -> ReallyMeHpkeSuite {
    guard isPresent, value.unknownFields.data.isEmpty else {
      throw ReallyMeCryptoError.invalidInput
    }
    guard case .hpkeSuite(let hpke)? = value.algorithm, hpke.unknownFields.data.isEmpty else {
      throw ReallyMeCryptoError.invalidInput
    }
    return try fromProto(hpke)
  }
}
