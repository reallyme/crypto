// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import ReallyMeCryptoProto

struct SlhDsaParameters {
  let suite: ReallyMeProtoSignatureAlgorithm
  let seed: Int
  let publicKey: Int
  let secretKey: Int
  let signature: Int

  init(_ algorithm: ReallyMeSignatureAlgorithm) throws(ReallyMeCryptoError) {
    suite = algorithm.protobufSignatureAlgorithm

    switch suite {
    case .slhDsaSha2128S, .slhDsaShake128S:
      (seed, publicKey, secretKey, signature) = (16, 32, 64, 7_856)
    case .slhDsaSha2128F, .slhDsaShake128F:
      (seed, publicKey, secretKey, signature) = (16, 32, 64, 17_088)
    case .slhDsaSha2192S, .slhDsaShake192S:
      (seed, publicKey, secretKey, signature) = (24, 48, 96, 16_224)
    case .slhDsaSha2192F, .slhDsaShake192F:
      (seed, publicKey, secretKey, signature) = (24, 48, 96, 35_664)
    case .slhDsaSha2256S, .slhDsaShake256S:
      (seed, publicKey, secretKey, signature) = (32, 64, 128, 29_792)
    case .slhDsaSha2256F, .slhDsaShake256F:
      (seed, publicKey, secretKey, signature) = (32, 64, 128, 49_856)
    default:
      throw ReallyMeCryptoError.unsupportedAlgorithm
    }
  }
}

extension ReallyMeSignatureAlgorithm {
  package var protobufSignatureAlgorithm: ReallyMeProtoSignatureAlgorithm {
    switch self {
    case .ed25519:
      .ed25519
    case .ecdsaP256Sha256:
      .ecdsaP256Sha256
    case .ecdsaP384Sha384:
      .ecdsaP384Sha384
    case .ecdsaP521Sha512:
      .ecdsaP521Sha512
    case .ecdsaSecp256k1Sha256:
      .ecdsaSecp256K1Sha256
    case .bip340SchnorrSecp256k1Sha256:
      .bip340SchnorrSecp256K1Sha256
    case .rsaPkcs1v15Sha1:
      .rsaPkcs1V15Sha1
    case .rsaPkcs1v15Sha256:
      .rsaPkcs1V15Sha256
    case .rsaPkcs1v15Sha384:
      .rsaPkcs1V15Sha384
    case .rsaPkcs1v15Sha512:
      .rsaPkcs1V15Sha512
    case .rsaPssSha1Mgf1Sha1:
      .rsaPssSha1Mgf1Sha1
    case .rsaPssSha256Mgf1Sha256:
      .rsaPssSha256Mgf1Sha256
    case .rsaPssSha384Mgf1Sha384:
      .rsaPssSha384Mgf1Sha384
    case .rsaPssSha512Mgf1Sha512:
      .rsaPssSha512Mgf1Sha512
    case .mlDsa44:
      .mlDsa44
    case .mlDsa65:
      .mlDsa65
    case .mlDsa87:
      .mlDsa87
    case .slhDsaSha2_128s:
      .slhDsaSha2128S
    case .slhDsaSha2_128f:
      .slhDsaSha2128F
    case .slhDsaSha2_192s:
      .slhDsaSha2192S
    case .slhDsaSha2_192f:
      .slhDsaSha2192F
    case .slhDsaSha2_256s:
      .slhDsaSha2256S
    case .slhDsaSha2_256f:
      .slhDsaSha2256F
    case .slhDsaShake128s:
      .slhDsaShake128S
    case .slhDsaShake128f:
      .slhDsaShake128F
    case .slhDsaShake192s:
      .slhDsaShake192S
    case .slhDsaShake192f:
      .slhDsaShake192F
    case .slhDsaShake256s:
      .slhDsaShake256S
    case .slhDsaShake256f:
      .slhDsaShake256F
    }
  }
}
