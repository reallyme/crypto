// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import XCTest

@testable import ReallyMeCrypto

final class CryptoKitPlaintextTests: XCTestCase {
  func testCryptoKitPlaintextTransferClearsTemporaryStorage() throws {
    for size in [0, 8, 1024] {
      var bytes = Data(repeating: 0xa5, count: size)
      let result = try ReallyMeCryptoMemory.takePlaintext(&bytes, expectedCount: size)
      XCTAssertEqual(result, [UInt8](repeating: 0xa5, count: size))
      XCTAssertEqual(bytes, Data(count: size))
    }
  }

  func testCryptoKitPlaintextMismatchClearsRejectedOutput() {
    for size in [8, 1024] {
      var bytes = Data(repeating: 0xa5, count: size)
      XCTAssertThrowsError(try ReallyMeCryptoMemory.takePlaintext(&bytes, expectedCount: size - 1))
      {
        XCTAssertEqual($0 as? ReallyMeCryptoError, .providerFailure)
      }
      XCTAssertEqual(bytes, Data(count: size))
    }
  }
}
