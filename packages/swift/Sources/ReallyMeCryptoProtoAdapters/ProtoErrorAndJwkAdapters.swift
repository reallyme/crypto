// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCrypto
import ReallyMeCryptoProto
import SwiftProtobuf

extension ReallyMeCryptoProtoAdapters {
  public static func fromProto(
    _ value: ReallyMeCryptoProto.ReallyMeProtoJsonWebKey
  ) throws(ReallyMeCryptoError) -> ReallyMeJwkKey {
    guard value.hasAlgorithm, value.canonicalJcs.count <= JwkLimits.maxCanonicalJcsBytes else {
      throw ReallyMeCryptoError.invalidInput
    }
    let algorithm = try jwkAlgorithm(fromProto: value.algorithm)
    let publicKey = Array(value.publicKey)
    let jwk = try ReallyMeJwk.toJwk(algorithm: algorithm, publicKey: publicKey)
    if value.canonicalJcs.isEmpty == false {
      guard value.canonicalJcs == Data(try ReallyMeJwk.toJcs(jwk).utf8) else {
        throw ReallyMeCryptoError.invalidInput
      }
    }
    return ReallyMeJwkKey(algorithm: algorithm, publicKey: publicKey, jwk: jwk)
  }

  public static func toProto(
    _ value: ReallyMeJwkKey
  ) throws(ReallyMeCryptoError) -> ReallyMeCryptoProto.ReallyMeProtoJsonWebKey {
    var key = ReallyMeCryptoProto.ReallyMeProtoJsonWebKey()
    let derived = try ReallyMeJwk.toJwk(algorithm: value.algorithm, publicKey: value.publicKey)
    guard derived == value.jwk else { throw ReallyMeCryptoError.invalidInput }
    key.algorithm = jwkAlgorithmToProto(value.algorithm)
    key.publicKey = Data(value.publicKey)
    key.canonicalJcs = Data(try ReallyMeJwk.toJcs(derived).utf8)
    guard key.canonicalJcs.count <= JwkLimits.maxCanonicalJcsBytes else { throw ReallyMeCryptoError.invalidInput }
    return key
  }
}
