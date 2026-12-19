// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import ReallyMeCryptoProto
import XCTest

@testable import ReallyMeCrypto

final class PlatformKeyCapabilitiesTests: XCTestCase {
  func testCompiledOperationsDoNotDependOnSecureEnclaveAvailability() throws {
    for secureEnclaveAvailable in [true, false] {
      let result = ReallyMeCrypto.platformKeyCapabilities(
        secureEnclaveAvailable: secureEnclaveAvailable)
      XCTAssertEqual(result.providers.count, 1)
      let provider = try XCTUnwrap(result.providers.first)
      XCTAssertEqual(provider.provider, .appleKeychain)
      XCTAssertEqual(provider.securityLevel, .secureEnclave)
      XCTAssertEqual(
        provider.hardwareAvailability, secureEnclaveAvailable ? .available : .unavailable)
      XCTAssertEqual(
        provider.operations.map(\.operation),
        [
          .p256Signing, .p256KeyAgreement, .p256Attestation, .mlDsa65Signing, .mlDsa87Signing,
          .mlKem768Decapsulation, .mlKem1024Decapsulation,
        ])
      XCTAssertEqual(
        provider.operations.map(\.compiled), [true, true, false, true, true, true, true])
      var pq: ReallyMeProtoPlatformKeyAvailability = .unavailable
      if #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0,
      *) {
        if secureEnclaveAvailable { pq = .unknown }
      }
      XCTAssertEqual(
        provider.operations.map(\.availability),
        [
          provider.hardwareAvailability, provider.hardwareAvailability, .unavailable, pq, pq, pq,
          pq,
        ])
    }
  }

  func testNativeProbeReportsCryptoKitAndRoundTripsThroughTheGeneratedContract() throws {
    let result = ReallyMeCrypto.platformKeyCapabilities()
    XCTAssertEqual(
      result,
      ReallyMeCrypto.platformKeyCapabilities(secureEnclaveAvailable: SecureEnclave.isAvailable))
    let bytes: [UInt8] = try result.serializedBytes()
    XCTAssertEqual(
      try ReallyMeProtoCryptoPlatformKeyCapabilitiesResult(serializedBytes: bytes), result)
  }
}

@available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
final class SecureEnclavePostQuantumTests: XCTestCase {
  func testMissingHardwareCannotUseSoftware() throws {
    try XCTSkipIf(SecureEnclave.isAvailable)
    XCTAssertThrowsError(try ReallyMeCrypto.generateSecureEnclaveMlDsa65SigningKey()) {
      XCTAssertEqual($0 as? ReallyMeCryptoError, .unsupportedPlatform)
    }
    XCTAssertThrowsError(try ReallyMeCrypto.generateSecureEnclaveMlDsa87SigningKey()) {
      XCTAssertEqual($0 as? ReallyMeCryptoError, .unsupportedPlatform)
    }
    XCTAssertThrowsError(try ReallyMeCrypto.generateSecureEnclaveMlKem768DecapsulationKey()) {
      XCTAssertEqual($0 as? ReallyMeCryptoError, .unsupportedPlatform)
    }
    XCTAssertThrowsError(try ReallyMeCrypto.generateSecureEnclaveMlKem1024DecapsulationKey()) {
      XCTAssertEqual($0 as? ReallyMeCryptoError, .unsupportedPlatform)
    }
  }

  func testDsa65Signing() throws {
    try XCTSkipUnless(SecureEnclave.isAvailable)
    let key = try ReallyMeCrypto.generateSecureEnclaveMlDsa65SigningKey()
    let message = Data([1, 2, 3])
    let signature = try key.signature(for: message)
    XCTAssertTrue(key.publicKey.isValidSignature(signature, for: message))
    XCTAssertFalse(key.publicKey.isValidSignature(signature, for: Data([1])))
  }

  func testDsa87Signing() throws {
    try XCTSkipUnless(SecureEnclave.isAvailable)
    let key = try ReallyMeCrypto.generateSecureEnclaveMlDsa87SigningKey()
    let message = Data([1, 2, 3])
    let signature = try key.signature(for: message)
    XCTAssertTrue(key.publicKey.isValidSignature(signature, for: message))
    XCTAssertFalse(key.publicKey.isValidSignature(signature, for: Data([1])))
  }

  func testKem768Decapsulation() throws {
    try XCTSkipUnless(SecureEnclave.isAvailable)
    let key = try ReallyMeCrypto.generateSecureEnclaveMlKem768DecapsulationKey()
    let result = try key.publicKey.encapsulate()
    XCTAssertEqual(try key.decapsulate(result.encapsulated), result.sharedSecret)
    XCTAssertThrowsError(try key.decapsulate(Data()))
  }

  func testKem1024Decapsulation() throws {
    try XCTSkipUnless(SecureEnclave.isAvailable)
    let key = try ReallyMeCrypto.generateSecureEnclaveMlKem1024DecapsulationKey()
    let result = try key.publicKey.encapsulate()
    XCTAssertEqual(try key.decapsulate(result.encapsulated), result.sharedSecret)
    XCTAssertThrowsError(try key.decapsulate(Data()))
  }
}
