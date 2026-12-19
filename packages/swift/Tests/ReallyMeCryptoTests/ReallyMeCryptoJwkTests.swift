// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCrypto
import XCTest

final class ReallyMeCryptoJwkTests: XCTestCase {
  func testJwksExtensionMembersCountTowardSetLimit() throws {
    try installReallyMeCodecProviderForTest()
    let extensions = (1...15).map { "\"x-\($0)\":null" }.joined(separator: ",")
    let exact = Data("{\"keys\":[],\(extensions)}".utf8)
    XCTAssertTrue(try ReallyMeJwk.fromJwksJson(exact).isEmpty)
    let surplus = Data("{\"keys\":[],\(extensions),\"extra\":null}".utf8)
    XCTAssertThrowsError(try ReallyMeJwk.fromJwksJson(surplus)) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
  }

  func testJwksUtf8InputLimitPrecedesCanonicalization() throws {
    try installReallyMeCodecProviderForTest()
    var document = Data(#"{"keys":[],"x-note":"é水🔑"}"#.utf8)
    document.append(Data(repeating: 0x20, count: 1_048_576 - document.count))
    XCTAssertTrue(try ReallyMeJwk.fromJwksJson(document).isEmpty)
    document.append(0x20)
    XCTAssertThrowsError(try ReallyMeJwk.fromJwksJson(document)) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
  }

  func testJwksConstructionLimit() throws {
    let key = ReallyMeJwkDocument(
      algorithm: .p256, kty: "EC", alg: "ES256", keyUse: "sig", crv: "P-256",
      x: "x", y: "y", publicKey: nil)
    var keys = Array(repeating: key, count: 1024)
    let set = try ReallyMeJwks(keys: keys)
    keys.append(key)
    XCTAssertEqual(set.keys.count, 1024)
    XCTAssertThrowsError(try ReallyMeJwks(keys: keys)) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
  }

  func testSharedJwkMetadataPolicy() throws {
    try installReallyMeCodecProviderForTest()
    let data = try Data(contentsOf: reallyMeVectorURL("jwk_policy.json"))
    let decoded = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    let valid = try XCTUnwrap(decoded["valid_jwk"] as? [[String: Any]])
    let invalid = try XCTUnwrap(decoded["invalid_jwk"] as? [[String: Any]])
    let validSets = try XCTUnwrap(decoded["valid_jwks"] as? [[String: Any]])
    for value in valid {
      let json = try JSONSerialization.data(withJSONObject: value)
      XCTAssertFalse(try ReallyMeJwk.fromJwkJson(json).publicKey.isEmpty)
    }
    let nullCases = try XCTUnwrap(decoded["null_metadata_jwk"] as? [[String: Any]])
    for value in nullCases {
      let withNull = try ReallyMeJwk.fromJwkJson(
        JSONSerialization.data(withJSONObject: XCTUnwrap(value["with_null"])))
      let withoutNull = try ReallyMeJwk.fromJwkJson(
        JSONSerialization.data(withJSONObject: XCTUnwrap(value["without_null"])))
      XCTAssertEqual(withNull.algorithm, withoutNull.algorithm)
      XCTAssertEqual(withNull.publicKey, withoutNull.publicKey)
      XCTAssertEqual(try ReallyMeJwk.toJcs(withNull.jwk), try ReallyMeJwk.toJcs(withoutNull.jwk))
    }
    for json in try XCTUnwrap(decoded["invalid_jwk_json"] as? [String]) {
      XCTAssertThrowsError(try ReallyMeJwk.fromJwkJson(Data(json.utf8))) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
    }
    for value in invalid {
      let json = try JSONSerialization.data(withJSONObject: value)
      XCTAssertThrowsError(try ReallyMeJwk.fromJwkJson(json)) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
    }
    for value in validSets {
      let json = try JSONSerialization.data(withJSONObject: value)
      XCTAssertEqual(try ReallyMeJwk.fromJwksJson(json).count, 1)
    }
  }

  func testJcsRejectsContradictoryProfileAndCoordinates() {
    for (alg, y) in [("ES256", nil), ("EdDSA", "unexpected")] {
      let key = ReallyMeJwkDocument(
        algorithm: .ed25519, kty: "OKP", alg: alg, keyUse: "sig", crv: "Ed25519",
        x: "x", y: y, publicKey: nil)
      XCTAssertThrowsError(try ReallyMeJwk.toJcs(key)) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
      XCTAssertThrowsError(try ReallyMeJwk.publicKeyBytes(from: key)) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
    }
  }

  func testToJcsPreservesMalformedDocumentError() {
    let malformed = ReallyMeJwkDocument(
      algorithm: .p256,
      kty: "EC",
      alg: "ES256",
      keyUse: "sig",
      crv: nil,
      x: nil,
      y: nil,
      publicKey: nil
    )

    XCTAssertThrowsError(try ReallyMeJwk.toJcs(malformed)) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
    XCTAssertThrowsError(try ReallyMeJwk.publicKeyBytes(from: malformed)) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
  }
  func testJwkVectorsMatchPackageFacade() throws {
    try installReallyMeCodecProviderForTest()
    let data = try Data(contentsOf: reallyMeVectorURL("jwk.json"))
    let vectors = try JSONDecoder().decode(JwkVectorFile.self, from: data)

    for vector in vectors.vectors {
      guard let algorithm = ReallyMeJwkAlgorithm(rawValue: vector.alg) else {
        XCTFail("unsupported JWK vector algorithm")
        continue
      }
      let publicKey = try Self.base64UrlBytes(vector.publicKey)
      XCTAssertEqual(publicKey.count, vector.publicKeyLength)

      let jwk = try ReallyMeJwk.toJwk(algorithm: algorithm, publicKey: publicKey)
      XCTAssertEqual(try ReallyMeJwk.toJcs(jwk), vector.jwkJcs)
      XCTAssertEqual(try ReallyMeJwk.publicKeyBytes(from: jwk), publicKey)

      let parsed = try ReallyMeJwk.fromJwkJson(Data(vector.jwkJcs.utf8))
      XCTAssertEqual(parsed.algorithm, algorithm)
      XCTAssertEqual(parsed.publicKey, publicKey)
      XCTAssertEqual(try ReallyMeJwk.toJcs(parsed.jwk), vector.jwkJcs)
    }
  }

  func testX25519JwkRejectsMaskedHighBitAlias() throws {
    try installReallyMeCodecProviderForTest()
    let data = try Data(contentsOf: reallyMeVectorURL("jwk.json"))
    let vectors = try JSONDecoder().decode(JwkVectorFile.self, from: data)
    let vector = try XCTUnwrap(vectors.vectors.first { $0.alg == "X25519" })
    var aliased = try Self.base64UrlBytes(vector.publicKey)
    aliased[31] |= 0x80

    XCTAssertThrowsError(try ReallyMeJwk.toJwk(algorithm: .x25519, publicKey: aliased)) { error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
    XCTAssertThrowsError(try ReallyMeMultikey.encode(.x25519PublicKey, publicKey: aliased)) {
      error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
  }

  func testEd25519EnvelopesRejectInvalidPointIdentities() throws {
    let codec = try installReallyMeCodecProviderForTest()
    var identity = [UInt8](repeating: 0, count: 32)
    identity[0] = 1
    var aliasedIdentity = [UInt8](repeating: 0xff, count: 32)
    aliasedIdentity[0] = 0xee
    aliasedIdentity[31] = 0x7f
    for publicKey in [identity, aliasedIdentity, [UInt8](repeating: 0, count: 32)] {
      XCTAssertThrowsError(try ReallyMeJwk.toJwk(algorithm: .ed25519, publicKey: publicKey)) {
        error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
      XCTAssertThrowsError(try ReallyMeMultikey.encode(.ed25519PublicKey, publicKey: publicKey)) {
        error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
      let rawMultikey = try codec.multikeyEncode(
        codecName: "ed25519-pub", publicKey: publicKey)
      XCTAssertThrowsError(try ReallyMeMultikey.parse(rawMultikey)) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
      let encoded = Data(publicKey).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
      let json = #"{"crv":"Ed25519","kty":"OKP","x":"\#(encoded)"}"#
      XCTAssertThrowsError(try ReallyMeJwk.fromJwkJson(Data(json.utf8))) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
    }
  }

  func testX25519EnvelopesRejectNonCanonicalFieldAliases() throws {
    try installReallyMeCodecProviderForTest()
    var publicKey = [UInt8](repeating: 0xff, count: 32)
    publicKey[31] = 0x7f
    publicKey[0] = 0xeb
    XCTAssertEqual(
      try ReallyMeJwk.toJwk(algorithm: .x25519, publicKey: publicKey).crv,
      "X25519")

    // p - 1 (0xec) is a Curve25519 low-order point; 0xed..0xff are non-canonical >= p.
    for lowByte in 0xec...0xff {
      publicKey[0] = UInt8(lowByte)
      XCTAssertThrowsError(try ReallyMeJwk.toJwk(algorithm: .x25519, publicKey: publicKey)) {
        error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
      XCTAssertThrowsError(try ReallyMeMultikey.encode(.x25519PublicKey, publicKey: publicKey)) {
        error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
    }

    // Off-curve P-256/secp256k1 and non-reduced ML-KEM encodings must be rejected by Multikey.
    var badEc = [UInt8](repeating: 0xff, count: 33)
    badEc[0] = 0x02
    for alg: ReallyMeMulticodecKeyAlgorithm in [.p256PublicKey, .secp256k1PublicKey] {
      XCTAssertThrowsError(try ReallyMeMultikey.encode(alg, publicKey: badEc)) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
    }
    let badMlKem = [UInt8](repeating: 0xff, count: 1184)
    XCTAssertThrowsError(try ReallyMeMultikey.encode(.mlKem768PublicKey, publicKey: badMlKem)) {
      error in
      XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
    }
  }

  func testJwkParserRejectsPrivateKeyMembers() throws {
    try installReallyMeCodecProviderForTest()
    let publicX = "bd_77DacquIWpfuZCAps4BN5nYvqANOYBNepDXNQLYI"
    for name in ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv", "privateKey", "secretKey"] {
      let json =
        #"{"alg":"EdDSA","crv":"Ed25519","kty":"OKP","use":"sig","x":"\#(publicX)","\#(name)":"redacted-test-value"}"#
      XCTAssertThrowsError(try ReallyMeJwk.fromJwkJson(Data(json.utf8))) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
    }
  }

  func testJwkParserRejectsDuplicateUnknownAndMixedShapeMembers() throws {
    try installReallyMeCodecProviderForTest()
    let publicX = "bd_77DacquIWpfuZCAps4BN5nYvqANOYBNepDXNQLYI"
    let valid = #"{"alg":"EdDSA","crv":"Ed25519","kty":"OKP","use":"sig","x":"\#(publicX)"}"#
    let malformed = [
      #"{"alg":"EdDSA","crv":"Ed25519","kty":"OKP","kty":"OKP","use":"sig","x":"\#(publicX)"}"#,
      #"{"alg":"EdDSA","crv":"Ed25519","kty":"OKP","use":"sig","x":"\#(publicX)","unknown":"value"}"#,
      #"{"alg":"EdDSA","crv":"Ed25519","kty":"OKP","use":"sig","x":"\#(publicX)","y":"\#(publicX)"}"#,
    ]
    for json in malformed {
      XCTAssertThrowsError(try ReallyMeJwk.fromJwkJson(Data(json.utf8))) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
    }
    let jwksWithUnknownMember = #"{"keys":[\#(valid)],"unknown":"value"}"#
    XCTAssertEqual(try ReallyMeJwk.fromJwksJson(Data(jwksWithUnknownMember.utf8)).count, 1)
  }

  func testJwkParserRejectsMismatchedEcCoordinates() throws {
    try installReallyMeCodecProviderForTest()
    let data = try Data(contentsOf: reallyMeVectorURL("jwk.json"))
    let vectors = try JSONDecoder().decode(JwkVectorFile.self, from: data)

    for algorithm in ["P-256", "secp256k1"] {
      let vector = try XCTUnwrap(vectors.vectors.first { $0.alg == algorithm })
      for mutation in [YMutation.sameParity, .oppositeParity] {
        let json = try Self.mutatedEcJwkJson(vector.jwkJcs, mutation: mutation)
        XCTAssertThrowsError(try ReallyMeJwk.fromJwkJson(Data(json.utf8)), algorithm) { error in
          XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
        }
      }
    }
  }

  func testOkpMetadataIsOptionalButConflictsAreRejected() throws {
    try installReallyMeCodecProviderForTest()
    let publicX = "bd_77DacquIWpfuZCAps4BN5nYvqANOYBNepDXNQLYI"
    let omitted = #"{"crv":"Ed25519","kty":"OKP","x":"\#(publicX)"}"#
    XCTAssertEqual(
      try ReallyMeJwk.fromJwkJson(Data(omitted.utf8)).algorithm,
      .ed25519
    )

    for metadata in [#""alg":"ECDH-ES","#, #""use":"enc","#] {
      let conflicting = #"{\#(metadata)"crv":"Ed25519","kty":"OKP","x":"\#(publicX)"}"#
      XCTAssertThrowsError(try ReallyMeJwk.fromJwkJson(Data(conflicting.utf8))) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
    }
  }

  func testMultikeyRejectsInvalidEcPointsAndNonReducedMlKem() throws {
    try installReallyMeCodecProviderForTest()
    let ecCases: [(ReallyMeMulticodecKeyAlgorithm, Int)] = [
      (.p256PublicKey, 33),
      (.p384PublicKey, 49),
      (.p521PublicKey, 67),
      (.secp256k1PublicKey, 33),
    ]
    for (algorithm, width) in ecCases {
      var badPrefix = [UInt8](repeating: 0, count: width)
      badPrefix[0] = 0x04
      XCTAssertThrowsError(try ReallyMeMultikey.encode(algorithm, publicKey: badPrefix)) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
      var allFf = [UInt8](repeating: 0xff, count: width)
      allFf[0] = 0x02
      XCTAssertThrowsError(try ReallyMeMultikey.encode(algorithm, publicKey: allFf)) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
    }
    let mlKemCases: [(ReallyMeMulticodecKeyAlgorithm, Int)] = [
      (.mlKem512PublicKey, 800),
      (.mlKem768PublicKey, 1184),
      (.mlKem1024PublicKey, 1568),
    ]
    for (algorithm, width) in mlKemCases {
      let nonReduced = [UInt8](repeating: 0xff, count: width)
      XCTAssertThrowsError(try ReallyMeMultikey.encode(algorithm, publicKey: nonReduced)) { error in
        XCTAssertEqual(error as? ReallyMeCryptoError, .invalidInput)
      }
    }
  }

  private static func base64UrlBytes(_ encoded: String) throws -> [UInt8] {
    let paddingLength = (4 - (encoded.count % 4)) % 4
    let padded =
      encoded
      .replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/") + String(repeating: "=", count: paddingLength)
    guard let data = Data(base64Encoded: padded) else {
      throw ReallyMeCryptoError.invalidInput
    }
    return Array(data)
  }

  private static func base64UrlString(_ bytes: [UInt8]) -> String {
    Data(bytes).base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  private static func mutatedEcJwkJson(_ json: String, mutation: YMutation) throws -> String {
    let decoded = try JSONSerialization.jsonObject(with: Data(json.utf8))
    guard var object = decoded as? [String: Any], let encodedY = object["y"] as? String else {
      throw ReallyMeCryptoError.invalidInput
    }
    var y = try base64UrlBytes(encodedY)
    switch mutation {
    case .sameParity:
      y[0] ^= 0x02
    case .oppositeParity:
      y[31] ^= 0x01
    }
    object["y"] = base64UrlString(y)
    let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    guard let output = String(data: data, encoding: .utf8) else {
      throw ReallyMeCryptoError.invalidInput
    }
    return output
  }
}

private enum YMutation {
  case sameParity
  case oppositeParity
}

private struct JwkVectorFile: Decodable {
  let vectors: [JwkVector]
}

private struct JwkVector: Decodable {
  let alg: String
  let publicKey: String
  let publicKeyLength: Int
  let jwkJcs: String

  enum CodingKeys: String, CodingKey {
    case alg
    case publicKey = "public_key"
    case publicKeyLength = "public_key_length"
    case jwkJcs = "jwk_jcs"
  }
}
