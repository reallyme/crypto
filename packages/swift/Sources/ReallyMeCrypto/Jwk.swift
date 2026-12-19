// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Foundation
import ReallyMeCodec
import ReallyMeCryptoProto
import SwiftProtobuf

/// JWK conversion for package consumers.
///
/// Crypto owns key-shape validation and EC point conversion. Codec-specific
/// operations such as base64url and JCS are delegated to `reallyme-codec` so the
/// package lanes do not drift from the Rust codec implementation.
enum JwkProvider {
  static func toJwk(
    algorithm: ReallyMeJwkAlgorithm,
    publicKey: [UInt8]
  ) throws(ReallyMeCryptoError) -> ReallyMeJwkDocument {
    let spec = algorithm.spec
    guard publicKey.count == spec.publicKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }
    if algorithm == .x25519 && !ReallyMeX25519Identity.isCanonical(publicKey) {
      throw ReallyMeCryptoError.invalidInput
    }
    if algorithm == .ed25519 {
      try ReallyMeEd25519Identity.validate(publicKey)
    }

    if spec.kty == "EC" {
      let uncompressed = try decompressEcPublicKey(algorithm: algorithm, publicKey: publicKey)
      return ReallyMeJwkDocument(
        algorithm: algorithm,
        kty: spec.kty,
        alg: spec.alg,
        keyUse: spec.keyUse,
        crv: spec.crv,
        x: try codecBase64urlEncode(Array(uncompressed[1..<spec.publicKeyLength])),
        y: try codecBase64urlEncode(Array(uncompressed[spec.publicKeyLength...])),
        publicKey: nil
      )
    }

    let encodedPublicKey = try codecBase64urlEncode(publicKey)
    return ReallyMeJwkDocument(
      algorithm: algorithm,
      kty: spec.kty,
      alg: spec.alg,
      keyUse: spec.keyUse,
      crv: spec.crv,
      x: spec.kty == "OKP" ? encodedPublicKey : nil,
      y: nil,
      publicKey: spec.kty == "AKP" ? encodedPublicKey : nil
    )
  }

  static func toJcs(_ jwk: ReallyMeJwkDocument) throws(ReallyMeCryptoError) -> String {
    let fields = try checkedFields(jwk)
    let json: String
    do {
      json = try fields.jsonString()
    } catch {
      throw .invalidInput
    }
    do {
      return try ReallyMeCryptoCodecProvider.requireCodec().canonicalizeJson(json)
    } catch {
      throw mapCodecError(error)
    }
  }

  static func checkedFields(_ jwk: ReallyMeJwkDocument) throws(ReallyMeCryptoError)
    -> ReallyMeProtoPublicJwkJsonFields
  {
    let spec = jwk.algorithm.spec
    let members = try JwkNames.members(for: jwk.kty)
    guard jwk.kty == spec.kty, jwk.crv == spec.crv, jwk.alg == spec.alg, jwk.keyUse == spec.keyUse,
      (jwk.x != nil) == members.contains(JwkNames.x),
      (jwk.y != nil) == members.contains(JwkNames.y),
      (jwk.publicKey != nil) == members.contains(JwkNames.publicKey)
    else {
      throw .invalidInput
    }
    return jwk.jsonFields
  }

  static func read(_ fields: ReallyMeProtoPublicJwkJsonFields) throws(ReallyMeCryptoError)
    -> ReallyMeJwkKey
  {
    guard fields.hasKty, fields.kty == "AKP" ? fields.hasAlg : fields.hasCrv else {
      throw .invalidInput
    }
    let selector = fields.kty == "AKP" ? fields.alg : fields.crv
    guard let algorithm = ReallyMeJwkAlgorithm(rawValue: selector) else {
      throw .unsupportedAlgorithm
    }
    let spec = algorithm.spec
    let allowed = try JwkNames.members(for: spec.kty).union([JwkNames.kid])
    try ReallyMeJwk.checkMembers(fields, allowed: allowed)
    guard fields.kty == spec.kty,
      !fields.hasAlg || fields.alg == spec.alg,
      !fields.hasUsage || fields.usage == spec.keyUse
    else { throw .invalidInput }

    let publicKey: [UInt8]
    switch spec.kty {
    case "EC":
      guard fields.hasX, fields.hasY else { throw .invalidInput }
      publicKey = try compressEcPublicKey(
        algorithm: algorithm, x: codecBase64urlDecode(fields.x, spec: spec),
        y: codecBase64urlDecode(fields.y, spec: spec))
    case "AKP":
      guard fields.hasPublicKey else { throw .invalidInput }
      publicKey = try codecBase64urlDecode(fields.publicKey, spec: spec)
    case "OKP":
      guard fields.hasX else { throw .invalidInput }
      publicKey = try codecBase64urlDecode(fields.x, spec: spec)
    default:
      throw .unsupportedAlgorithm
    }
    let jwk = try toJwk(algorithm: algorithm, publicKey: publicKey)
    return ReallyMeJwkKey(algorithm: algorithm, publicKey: publicKey, jwk: jwk)
  }

  private static func decompressEcPublicKey(
    algorithm: ReallyMeJwkAlgorithm,
    publicKey: [UInt8]
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    let width = algorithm.spec.publicKeyLength
    guard publicKey.count == width, publicKey.first == 2 || publicKey.first == 3 else {
      throw ReallyMeCryptoError.invalidInput
    }
    let point: [UInt8]
    switch algorithm {
    case .p256:
      do {
        point = Array(
          try P256.Signing.PublicKey(compressedRepresentation: Data(publicKey)).x963Representation)
      } catch {
        throw ReallyMeCryptoError.invalidInput
      }
    case .secp256k1:
      point = try ReallyMeSecp256k1.decompressPublicKey(publicKey: publicKey)
    default:
      throw ReallyMeCryptoError.unsupportedAlgorithm
    }
    guard point.count == 2 * width - 1, point.first == 4 else {
      throw ReallyMeCryptoError.invalidInput
    }
    return point
  }

  private static func compressEcPublicKey(
    algorithm: ReallyMeJwkAlgorithm,
    x: [UInt8],
    y: [UInt8]
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    let width = algorithm.spec.publicKeyLength
    guard x.count == width - 1, y.count == width - 1 else {
      throw ReallyMeCryptoError.invalidInput
    }
    let prefix: UInt8
    guard let last = y.last else {
      throw ReallyMeCryptoError.invalidInput
    }
    prefix = (last & 1) == 0 ? 0x02 : 0x03
    let compressed = [prefix] + x
    let uncompressed = try decompressEcPublicKey(algorithm: algorithm, publicKey: compressed)
    guard
      uncompressed[1..<width].elementsEqual(x),
      uncompressed[width...].elementsEqual(y)
    else {
      throw ReallyMeCryptoError.invalidInput
    }
    return compressed
  }

  static func canonicalJsonObject(_ data: Data) throws(ReallyMeCryptoError) -> [String:
    Google_Protobuf_Value]
  {
    guard data.count <= JwkLimits.maxJsonInputBytes, let json = String(data: data, encoding: .utf8)
    else {
      throw ReallyMeCryptoError.invalidInput
    }
    let canonical: String
    do {
      canonical = try ReallyMeCryptoCodecProvider.requireCodec().canonicalizeJson(json)
    } catch {
      throw mapCodecError(error)
    }
    // Preserve presence and reject non-string coordinates before projection.
    // Decoding directly into optional strings would conflate null and absence.
    do {
      return try Google_Protobuf_Struct(jsonString: canonical).fields
    } catch {
      throw ReallyMeCryptoError.invalidInput
    }
  }

  private static func codecBase64urlEncode(_ bytes: [UInt8]) throws(ReallyMeCryptoError) -> String {
    do {
      return try ReallyMeCryptoCodecProvider.requireCodec().base64urlEncode(bytes)
    } catch {
      throw mapCodecError(error)
    }
  }

  private static func codecBase64urlDecode(_ encoded: String, spec: ReallyMeJwkSpec)
    throws(ReallyMeCryptoError) -> [UInt8]
  {
    guard encoded.utf8.count == spec.encodedMemberLength else { throw .invalidInput }
    do {
      return try ReallyMeCryptoCodecProvider.requireCodec().base64urlDecode(encoded)
    } catch {
      throw mapCodecError(error)
    }
  }
}
