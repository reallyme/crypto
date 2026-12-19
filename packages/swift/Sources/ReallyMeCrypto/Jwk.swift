// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Foundation
import ReallyMeCodec
import SwiftProtobuf

/// JWK conversion for package consumers.
///
/// Crypto owns key-shape validation and EC point conversion. Codec-specific
/// operations such as base64url and JCS are delegated to `reallyme-codec` so the
/// package lanes do not drift from the Rust codec implementation.
public enum ReallyMeJwk {
  private static let maxJwkJsonBytes = 1_048_576
  public static func toJwk(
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

  public static func toJcs(_ jwk: ReallyMeJwkDocument) throws(ReallyMeCryptoError) -> String {
    let json = try jwkJson(jwk)
    do {
      return try ReallyMeCryptoCodecProvider.requireCodec().canonicalizeJson(json)
    } catch {
      throw mapCodecError(error)
    }
  }

  private static func jwkJson(_ jwk: ReallyMeJwkDocument) throws(ReallyMeCryptoError) -> String {
    switch jwk.kty {
    case "EC":
      guard jwk.crv != nil, jwk.x != nil, jwk.y != nil, jwk.publicKey == nil else {
        throw ReallyMeCryptoError.invalidInput
      }
    case "OKP":
      guard jwk.crv != nil, jwk.x != nil, jwk.y == nil, jwk.publicKey == nil else {
        throw ReallyMeCryptoError.invalidInput
      }
    case "AKP":
      guard jwk.publicKey != nil, jwk.crv == nil, jwk.x == nil, jwk.y == nil else {
        throw ReallyMeCryptoError.invalidInput
      }
    default:
      throw ReallyMeCryptoError.unsupportedAlgorithm
    }
    do {
      return try jwk.jsonFields.jsonString()
    } catch {
      throw ReallyMeCryptoError.invalidInput
    }
  }

  public static func fromJwkJson(_ data: Data) throws(ReallyMeCryptoError) -> ReallyMeJwkKey {
    try fromJwkObject(canonicalJsonObject(data))
  }

  public static func toJwks(_ keys: [ReallyMeJwkDocument]) -> ReallyMeJwks {
    ReallyMeJwks(keys: keys)
  }

  public static func fromJwksJson(_ data: Data) throws(ReallyMeCryptoError) -> [ReallyMeJwkKey] {
    let object = try canonicalJsonObject(data)
    guard
      case .listValue(let keys) = object[JwkNames.keys]?.kind,
      keys.values.count <= JwkLimits.maxKeys
    else {
      throw ReallyMeCryptoError.invalidInput
    }
    var parsedKeys: [ReallyMeJwkKey] = []
    parsedKeys.reserveCapacity(keys.values.count)
    for key in keys.values {
      guard case .structValue(let entry) = key.kind else {
        throw ReallyMeCryptoError.invalidInput
      }
      parsedKeys.append(try fromJwkObject(entry.fields))
    }
    return parsedKeys
  }

  public static func publicKeyBytes(from jwk: ReallyMeJwkDocument) throws(ReallyMeCryptoError)
    -> [UInt8]
  {
    return try fromJwkJson(Data(jwkJson(jwk).utf8)).publicKey
  }

  private static func fromJwkObject(_ object: [String: Google_Protobuf_Value])
    throws(ReallyMeCryptoError)
    -> ReallyMeJwkKey
  {
    guard JwkNames.privateMembers.isDisjoint(with: object.keys) else {
      throw ReallyMeCryptoError.invalidInput
    }
    guard case .stringValue(let kty) = object[JwkNames.kty]?.kind else {
      throw ReallyMeCryptoError.invalidInput
    }
    let algorithmName: String
    if kty == "AKP" {
      guard case .stringValue(let alg) = object[JwkNames.alg]?.kind else {
        throw ReallyMeCryptoError.invalidInput
      }
      algorithmName = alg
    } else {
      guard case .stringValue(let crv) = object[JwkNames.crv]?.kind else {
        throw ReallyMeCryptoError.invalidInput
      }
      algorithmName = crv
    }

    guard let algorithm = ReallyMeJwkAlgorithm(rawValue: algorithmName) else {
      throw ReallyMeCryptoError.unsupportedAlgorithm
    }
    let spec = algorithm.spec
    let allowedMemberNames: Set<String>
    switch spec.kty {
    case "EC":
      allowedMemberNames = JwkNames.ec
    case "OKP":
      allowedMemberNames = JwkNames.okp
    case "AKP":
      allowedMemberNames = JwkNames.akp
    default:
      throw ReallyMeCryptoError.unsupportedAlgorithm
    }
    guard object.count <= JwkLimits.maxMembers,
      Set(object.keys).allSatisfy({
        allowedMemberNames.contains($0) || $0 == JwkNames.kid || $0.hasPrefix("x-")
      }),
      optionalStringMemberMatches(object, name: JwkNames.kid)
    else {
      throw ReallyMeCryptoError.invalidInput
    }
    let metadataMatches =
      optionalStringMemberMatches(object, name: JwkNames.alg, expected: spec.alg)
      && optionalStringMemberMatches(object, name: JwkNames.usage, expected: spec.keyUse)
    guard
      kty == spec.kty,
      metadataMatches
    else {
      throw ReallyMeCryptoError.invalidInput
    }

    let publicKey: [UInt8]
    if spec.kty == "EC" {
      guard
        case .stringValue(let encodedX) = object[JwkNames.x]?.kind,
        case .stringValue(let encodedY) = object[JwkNames.y]?.kind
      else {
        throw ReallyMeCryptoError.invalidInput
      }
      publicKey = try compressEcPublicKey(
        algorithm: algorithm,
        x: Array(codecBase64urlDecode(encodedX)),
        y: Array(codecBase64urlDecode(encodedY))
      )
    } else if spec.kty == "AKP" {
      guard case .stringValue(let encodedPublicKey) = object[JwkNames.publicKey]?.kind else {
        throw ReallyMeCryptoError.invalidInput
      }
      publicKey = Array(try codecBase64urlDecode(encodedPublicKey))
    } else {
      guard case .stringValue(let encodedPublicKey) = object[JwkNames.x]?.kind else {
        throw ReallyMeCryptoError.invalidInput
      }
      publicKey = Array(try codecBase64urlDecode(encodedPublicKey))
    }

    guard publicKey.count == spec.publicKeyLength else {
      throw ReallyMeCryptoError.invalidInput
    }
    let jwk = try toJwk(algorithm: algorithm, publicKey: publicKey)
    return ReallyMeJwkKey(algorithm: algorithm, publicKey: publicKey, jwk: jwk)
  }

  private static func optionalStringMemberMatches(
    _ object: [String: Google_Protobuf_Value],
    name: String,
    expected: String? = nil
  ) -> Bool {
    guard let value = object[name] else {
      return true
    }
    // Rust's optional metadata contract treats explicit null as absence.
    switch value.kind {
    case .nullValue: return true
    case .stringValue(let text): return expected == nil || text == expected
    default: return false
    }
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

  private static func canonicalJsonObject(_ data: Data) throws(ReallyMeCryptoError) -> [String:
    Google_Protobuf_Value]
  {
    guard data.count <= maxJwkJsonBytes, let json = String(data: data, encoding: .utf8) else {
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

  private static func codecBase64urlDecode(_ encoded: String) throws(ReallyMeCryptoError) -> [UInt8]
  {
    do {
      return try ReallyMeCryptoCodecProvider.requireCodec().base64urlDecode(encoded)
    } catch {
      throw mapCodecError(error)
    }
  }
}
