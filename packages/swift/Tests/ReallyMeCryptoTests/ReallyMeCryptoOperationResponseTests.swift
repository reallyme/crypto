// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCryptoProto
import SwiftProtobuf
import XCTest

@testable import ReallyMeCrypto

extension ReallyMeCryptoRustCAbiTests {
  func testShakeExpansionThroughTheGeneratedOperation() throws {
    let crypto = ReallyMeCrypto(
      providers: ReallyMeCryptoProviders(rustCAbiLibrary: try Self.configuredRustCAbiLibrary())
    )
    func run(_ algorithm: ReallyMeProtoShakeAlgorithm, length: UInt32?) throws
      -> ReallyMeProtoCryptoOperationResponse
    {
      var request = ReallyMeProtoCryptoOperationRequest()
      request.shakeExpand.algorithm = algorithm
      request.shakeExpand.input = Data("abc".utf8)
      if let length {
        request.shakeExpand.outputLength = length
      }
      let encoded: [UInt8] = try request.serializedBytes()
      return try ReallyMeProtoCryptoOperationResponse(
        serializedBytes: crypto.processOperationResponse(encoded)
      )
    }

    let vectors: [(ReallyMeProtoShakeAlgorithm, String)] = [
      (.shake128, "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"),
      (.shake256, "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"),
    ]
    for (algorithm, expected) in vectors {
      let response = try run(algorithm, length: 32)
      XCTAssertEqual(response.result.shakeExpand.algorithm, algorithm)
      XCTAssertEqual(response.result.shakeExpand.output, Data(Self.bytes(expected)))
    }
    let empty = try run(.shake128, length: 0)
    XCTAssertEqual(empty.result.shakeExpand.algorithm, .shake128)
    XCTAssertTrue(empty.result.shakeExpand.output.isEmpty)
    let maximumWidth: UInt32 = 1_048_576
    let maximum = try run(.shake128, length: maximumWidth).result.shakeExpand
    XCTAssertEqual(maximum.algorithm, .shake128)
    XCTAssertEqual(maximum.output.count, Int(maximumWidth))
    // SHA-256 of the complete maximum-width SHAKE128 output from OpenSSL.
    XCTAssertEqual(
      ReallyMeDigest.sha256(Array(maximum.output)),
      Self.bytes("d694c48f77c24e42cbda2b9b811c3b28506b3a4df1aa1b594072331472789ecc")
    )
    XCTAssertEqual(
      try run(.shake128, length: nil).error.primitive.reason,
      .primitiveInvalidParameter
    )
    XCTAssertEqual(
      try run(.shake128, length: maximumWidth + 1).error.primitive.reason,
      .primitiveResourceLimitExceeded
    )
    XCTAssertEqual(
      try run(.UNRECOGNIZED(1234), length: 32).error.provider.reason,
      .providerUnsupportedAlgorithm
    )
  }

  func testPrimaryOperationResponseProcessorExecutesNativeOnce() throws {
    resetOperationResponseSingleCallFixture()
    let processor = ReallyMeRustCAbiOperationResponseProcessor(
      processOperationResponseFunction: operationResponseSingleCallFixture,
      processOperationResponseJsonFunction: operationResponseSingleCallFixture
    )

    XCTAssertEqual(
      try processor.processOperationResponse([0x09]),
      operationResponseSingleCallFixtureExpectedOutput
    )
    XCTAssertEqual(operationResponseSingleCallFixtureCallCount, 1)
  }

  func testGenericProtoAndProtoJsonLanesMatchGeneratedVector() throws {
    let library = try Self.configuredRustCAbiLibrary()
    let crypto = ReallyMeCrypto(
      providers: ReallyMeCryptoProviders(rustCAbiLibrary: library)
    )
    let vectorURL = try reallyMeVectorURL("operation_response.json")
    let vector = try JSONDecoder().decode(
      OperationResponseVector.self,
      from: Data(contentsOf: vectorURL)
    )

    XCTAssertEqual(
      try crypto.processOperationResponse(Self.base64UrlBytes(vector.requestProtobuf)),
      try Self.base64UrlBytes(vector.operationResponse)
    )
    XCTAssertEqual(
      try crypto.processOperationResponseJson(Self.base64UrlBytes(vector.requestJson)),
      try Self.base64UrlBytes(vector.operationResponse)
    )
    XCTAssertEqual(
      try crypto.processOperationResponse(Self.base64UrlBytes(vector.malformedProtobuf)),
      try Self.base64UrlBytes(vector.malformedProtobufResponse)
    )
    XCTAssertEqual(
      try crypto.processOperationResponseJson(Self.base64UrlBytes(vector.malformedJson)),
      try Self.base64UrlBytes(vector.malformedJsonResponse)
    )
  }
}

nonisolated(unsafe) private var operationResponseSingleCallFixtureCallCount = 0
private let operationResponseSingleCallFixtureExpectedOutput: [UInt8] = [0x01, 0x02, 0x03]

private func resetOperationResponseSingleCallFixture() {
  operationResponseSingleCallFixtureCallCount = 0
}

private func operationResponseSingleCallFixture(
  _: UnsafePointer<UInt8>?,
  _: Int,
  _ output: UnsafeMutablePointer<UInt8>?,
  _ outputLength: Int,
  _ producedLength: UnsafeMutablePointer<Int>?
) -> Int32 {
  operationResponseSingleCallFixtureCallCount += 1
  producedLength?.pointee = operationResponseSingleCallFixtureExpectedOutput.count
  guard let output, outputLength >= operationResponseSingleCallFixtureExpectedOutput.count else {
    return ReallyMeRustCAbiStatus.bufferTooSmall
  }
  for (index, byte) in operationResponseSingleCallFixtureExpectedOutput.enumerated() {
    output.advanced(by: index).pointee = byte
  }
  if outputLength > operationResponseSingleCallFixtureExpectedOutput.count {
    output.advanced(by: operationResponseSingleCallFixtureExpectedOutput.count).pointee = 0xA5
  }
  return ReallyMeRustCAbiStatus.ok
}

private struct OperationResponseVector: Decodable {
  let requestProtobuf: String
  let requestJson: String
  let operationResponse: String
  let malformedProtobuf: String
  let malformedProtobufResponse: String
  let malformedJson: String
  let malformedJsonResponse: String

  private enum CodingKeys: String, CodingKey {
    case requestProtobuf = "request_protobuf"
    case requestJson = "request_json"
    case operationResponse = "operation_response"
    case malformedProtobuf = "malformed_protobuf"
    case malformedProtobufResponse = "malformed_protobuf_response"
    case malformedJson = "malformed_json"
    case malformedJsonResponse = "malformed_json_response"
  }
}
