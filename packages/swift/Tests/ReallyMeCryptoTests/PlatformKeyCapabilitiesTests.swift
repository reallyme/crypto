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
        provider.operations.map(\.operation), [.p256Signing, .p256KeyAgreement, .p256Attestation])
      XCTAssertEqual(provider.operations.map(\.compiled), [true, true, false])
      XCTAssertEqual(
        provider.operations.map(\.availability),
        [provider.hardwareAvailability, provider.hardwareAvailability, .unavailable])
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
