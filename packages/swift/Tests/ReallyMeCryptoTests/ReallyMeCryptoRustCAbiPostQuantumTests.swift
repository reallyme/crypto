// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCrypto
import XCTest

extension ReallyMeCryptoRustCAbiTests {
  private struct SlhDsaOpenSSLFixture: Decodable {
    struct Vector: Decodable {
      let algorithm: String
      let publicKey: String
      let secretKey: String
      let keygenSeeds: String
      let signature: String
    }
    let message: String
    let vectors: [Vector]
  }

  func testSlhDsaOpenSslVectorsVerifyThroughCAbiForEverySuite() throws {
    let library = try Self.configuredRustCAbiLibrary()
    let provider = try ReallyMeRustCAbiSlhDsa(library: library)
    let decoder = JSONDecoder()
    decoder.keyDecodingStrategy = .convertFromSnakeCase
    let fixture = try decoder.decode(
      SlhDsaOpenSSLFixture.self,
      from: Data(contentsOf: reallyMeVectorURL("slh_dsa_openssl_pure.json"))
    )
    let message = try Self.base64UrlBytes(fixture.message)
    XCTAssertEqual(Set(fixture.vectors.map(\.algorithm)).count, 12)
    for vector in fixture.vectors {
      let algorithm = try XCTUnwrap(ReallyMeSignatureAlgorithm(rawValue: vector.algorithm))
      let publicKey = try Self.base64UrlBytes(vector.publicKey)
      var signature = try Self.base64UrlBytes(vector.signature)
      try provider.verify(algorithm, signature: signature, message: message, publicKey: publicKey)
      XCTAssertThrowsError(
        try provider.verify(
          algorithm, signature: Array(signature.dropFirst()), message: message, publicKey: publicKey
        )
      ) {
        XCTAssertEqual($0 as? ReallyMeCryptoError, .invalidInput)
      }
      if algorithm == .slhDsaSha2_192s || algorithm == .slhDsaShake256f {
        let secretKey = try Self.base64UrlBytes(vector.secretKey)
        let seeds = try Self.base64UrlBytes(vector.keygenSeeds)
        let width = seeds.count / 3
        let derived = try ReallyMeCrypto.deriveSlhDsaKeyPair(
          algorithm,
          skSeed: Array(seeds.prefix(width)),
          skPrf: Array(seeds.dropFirst(width).prefix(width)),
          pkSeed: Array(seeds.suffix(width)),
          rustCAbiLibrary: library
        )
        XCTAssertEqual(derived.publicKey, publicKey)
        XCTAssertEqual(derived.secretKey, secretKey)
        XCTAssertEqual(
          try provider.sign(algorithm, message: message, secretKey: secretKey), signature)
        let generated = try provider.generateKeyPair(algorithm)
        XCTAssertEqual(generated.publicKey.count, publicKey.count)
        XCTAssertEqual(generated.secretKey.count, secretKey.count)
      }
      signature[0] ^= 1
      XCTAssertThrowsError(
        try provider.verify(algorithm, signature: signature, message: message, publicKey: publicKey)
      ) {
        XCTAssertEqual($0 as? ReallyMeCryptoError, .invalidSignature)
      }
    }
  }

  func testRustCAbiMlKemVectorsWhenLibraryConfigured() throws {
    let library = try Self.configuredRustCAbiLibrary()

    try Self.assertMlKemVector(
      algorithm: .mlKem512,
      vectorFileName: "mlkem512.json",
      library: library
    )
    try Self.assertMlKemVector(
      algorithm: .mlKem768,
      vectorFileName: "mlkem768.json",
      library: library
    )
    try Self.assertMlKemVector(
      algorithm: .mlKem1024,
      vectorFileName: "mlkem1024.json",
      library: library
    )
  }

  func testRustCAbiMlDsaVectorsWhenLibraryConfigured() throws {
    let library = try Self.configuredRustCAbiLibrary()

    try Self.assertMlDsaVector(
      algorithm: .mlDsa44,
      vectorFileName: "ml_dsa_44.json",
      library: library
    )
    try Self.assertMlDsaVector(
      algorithm: .mlDsa65,
      vectorFileName: "ml_dsa_65.json",
      library: library
    )
    try Self.assertMlDsaVector(
      algorithm: .mlDsa87,
      vectorFileName: "ml_dsa_87.json",
      library: library
    )
  }

  func testRustCAbiSlhDsaVectorWhenLibraryConfigured() throws {
    let library = try Self.configuredRustCAbiLibrary()
    try Self.assertSlhDsaVector(library: library)
  }

  func testRustCAbiXWingVectorsWhenLibraryConfigured() throws {
    let library = try Self.configuredRustCAbiLibrary()
    let vectors = try Self.loadXWingVectors()

    try Self.assertXWingVector(
      algorithm: .xWing768,
      vector: vectors.xWing768,
      library: library
    )

    let freshKeyPair = try ReallyMeCrypto.generateKemKeyPair(.xWing768, rustCAbiLibrary: library)
    let freshEncapsulation = try ReallyMeCrypto.encapsulate(
      .xWing768,
      publicKey: freshKeyPair.publicKey,
      rustCAbiLibrary: library
    )
    XCTAssertEqual(
      try ReallyMeCrypto.decapsulate(
        .xWing768,
        ciphertext: freshEncapsulation.ciphertext,
        secretKey: freshKeyPair.secretKey,
        rustCAbiLibrary: library
      ),
      freshEncapsulation.sharedSecret
    )
  }
}
