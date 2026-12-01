// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCrypto
import ReallyMeCryptoProto
import SwiftProtobuf
import XCTest

extension ReallyMeCryptoRustCAbiTests {
  func testNistShakeThroughThePublicBinaryAPI() throws {
    let crypto = ReallyMeCrypto(
      providers: ReallyMeCryptoProviders(rustCAbiLibrary: try Self.configuredRustCAbiLibrary())
    )
    let corpora: [(ReallyMeProtoShakeAlgorithm, String, Int)] = [
      (.shake128, "shake-128", 269),
      (.shake256, "shake-256", 41),
    ]
    for (algorithm, directory, count) in corpora {
      let cases = try externalCases(
        "nist-acvp/hash/\(directory)/internalProjection.json", as: ShakeCase.self
      ).filter { $0.len.isMultiple(of: 8) && $0.outLen.isMultiple(of: 8) }
      XCTAssertEqual(cases.count, count)
      for vector in cases {
        let input = Data(Self.bytes(vector.msg))
        let expected = Data(Self.bytes(vector.md))
        XCTAssertEqual(input.count, Int(vector.len / 8), "NIST case \(vector.tcId)")
        XCTAssertEqual(expected.count, Int(vector.outLen / 8), "NIST case \(vector.tcId)")
        var request = ReallyMeProtoCryptoOperationRequest()
        request.shakeExpand.algorithm = algorithm
        request.shakeExpand.input = input
        request.shakeExpand.outputLength = vector.outLen / 8
        let response = try executeExternalCase(request, using: crypto)
        XCTAssertEqual(response.result.shakeExpand.algorithm, algorithm, "NIST case \(vector.tcId)")
        XCTAssertEqual(response.result.shakeExpand.output, expected, "NIST case \(vector.tcId)")
      }
    }
  }

  func testWycheproofHkdfSha512ThroughThePublicBinaryAPI() throws {
    let crypto = ReallyMeCrypto(
      providers: ReallyMeCryptoProviders(rustCAbiLibrary: try Self.configuredRustCAbiLibrary())
    )
    let cases = try externalCases("wycheproof/hkdf_sha512_test.json", as: HkdfCase.self)
    XCTAssertEqual(cases.count, 83)
    let wireWidths: Set<UInt32> = [16, 24, 32, 48, 64]
    var admitted = 0
    for vector in cases {
      var request = ReallyMeProtoCryptoOperationRequest()
      request.hkdfDerive.algorithm.kdf = .hkdfSha512
      request.hkdfDerive.inputKeyMaterial = Data(Self.bytes(vector.ikm))
      request.hkdfDerive.salt = Data(Self.bytes(vector.salt))
      request.hkdfDerive.info = Data(Self.bytes(vector.info))
      request.hkdfDerive.outputLength = vector.size
      let response = try executeExternalCase(request, using: crypto)
      if wireWidths.contains(vector.size) {
        XCTAssertEqual(vector.result, "valid", "Wycheproof case \(vector.tcId)")
        XCTAssertEqual(response.result.hkdfDerive.algorithm.kdf, .hkdfSha512)
        XCTAssertEqual(
          response.result.hkdfDerive.outputKeyMaterial, Data(Self.bytes(vector.okm)),
          "Wycheproof case \(vector.tcId)"
        )
        admitted += 1
      } else {
        XCTAssertEqual(
          response.error.primitive.reason, .primitiveInvalidParameter,
          "Wycheproof case \(vector.tcId)"
        )
      }
    }
    XCTAssertEqual(admitted, 30)
  }

  private func executeExternalCase(
    _ request: ReallyMeProtoCryptoOperationRequest,
    using crypto: ReallyMeCrypto
  ) throws -> ReallyMeProtoCryptoOperationResponse {
    let encoded: [UInt8] = try request.serializedBytes()
    return try ReallyMeProtoCryptoOperationResponse(
      serializedBytes: crypto.processOperationResponse(encoded)
    )
  }

  private func externalCases<Case: Decodable>(_ path: String, as _: Case.Type) throws -> [Case] {
    let data = try Data(contentsOf: reallyMeVectorURL("external/\(path)"))
    return try JSONDecoder().decode(Corpus<Case>.self, from: data).testGroups.flatMap(\.tests)
  }
}

private struct Corpus<Case: Decodable>: Decodable {
  struct Group: Decodable {
    let tests: [Case]
  }
  let testGroups: [Group]
}

private struct ShakeCase: Decodable {
  let tcId: Int
  let len: UInt32
  let msg: String
  let outLen: UInt32
  let md: String
}

private struct HkdfCase: Decodable {
  let tcId: Int
  let ikm: String
  let salt: String
  let info: String
  let size: UInt32
  let okm: String
  let result: String
}
