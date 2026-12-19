// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import XCTest

@testable import ReallyMeCrypto

private typealias MatchingProcessFunction =
  @convention(c) (
    UnsafePointer<UInt8>?, Int,
    UnsafeMutablePointer<UInt8>?, Int,
    UnsafeMutablePointer<Int>?
  ) -> Int32

private typealias MismatchedProcessFunction = @convention(c) () -> Int32

final class ReallyMeCryptoLinkedRustCAbiTypeSafetyTests: XCTestCase {
  func testKeyPairOutputRejectsPartialWritesBeforeTransfer() {
    var transferred = false
    XCTAssertThrowsError(
      try rustKeyPair(
        publicKeyLength: 3, secretKeyLength: 2,
        result: { _, _ in transferred = true }
      ) { publicBuffer, secretBuffer in
        XCTAssertEqual(publicBuffer.count, 3)
        XCTAssertEqual(secretBuffer.count, 2)
        publicBuffer[0] = 1
        secretBuffer[0] = 2
        return ReallyMeRustCAbiStatus.invalidArgument
      }
    ) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
    XCTAssertFalse(transferred)
  }

  func testDynamicProcessorOwnsLibraryUntilCallbacksAreReleased() throws {
    guard let path = ProcessInfo.processInfo.environment["REALLYME_CRYPTO_FFI_LIBRARY_PATH"] else {
      throw XCTSkip("a runtime Rust provider is required")
    }
    weak var owner: ReallyMeRustCAbiLibrary?
    var processor: ReallyMeRustCAbiOperationResponseProcessor?
    do {
      let library = try ReallyMeRustCAbiLibrary(path: path)
      owner = library
      processor = try ReallyMeRustCAbiOperationResponseProcessor(library: library)
    }
    withExtendedLifetime(processor) { XCTAssertNotNil(owner) }
    processor = nil
    XCTAssertNil(owner)
  }

  func testDynamicSymbolRejectsMismatchedFunctionTypeBeforeCasting() throws {
    guard let path = ProcessInfo.processInfo.environment["REALLYME_CRYPTO_FFI_LIBRARY_PATH"] else {
      throw XCTSkip("a runtime Rust provider is required")
    }
    let library = try ReallyMeRustCAbiLibrary(path: path)
    let _: RustCAbiBinding<MatchingProcessFunction> = try library.loadProcessOperationResponse()
    do {
      let _: RustCAbiBinding<MismatchedProcessFunction> = try library.loadFunction(
        "rm_crypto_process_operation_response",
        as: MismatchedProcessFunction.self
      )
      XCTFail("dynamic FFI accepted a mismatched function type")
    } catch {
      XCTAssertEqual(error, .providerFailure)
    }
  }

  func testLinkedSymbolRejectsMismatchedFunctionType() throws {
    guard ReallyMeRustCAbiLibrary.isBundledProviderAvailable else {
      throw XCTSkip("linked Rust provider is not part of this development build")
    }
    let library = try ReallyMeRustCAbiLibrary.bundledProvider()
    let _: RustCAbiBinding<MatchingProcessFunction> = try library.loadFunction(
      "rm_crypto_process_operation_response",
      as: MatchingProcessFunction.self
    )

    do {
      let _: RustCAbiBinding<MismatchedProcessFunction> = try library.loadFunction(
        "rm_crypto_process_operation_response",
        as: MismatchedProcessFunction.self
      )
      XCTFail("linked FFI accepted a mismatched function type")
    } catch {
      XCTAssertEqual(error, .providerFailure)
    }
  }
}
