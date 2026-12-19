// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// RSA signature verification backed by the ReallyMe Rust C ABI.
///
/// The SDK exposes RSA only as verification. These routes exist for X.509,
/// eMRTD passive authentication, and historical document verification;
/// package code must not add RSA signing without a separate key-residency and
/// padding policy review.
public struct ReallyMeRustCAbiRsa: Sendable {
  private let verifyPkcs1v15Function: RsaVerifyPkcs1v15Function
  private let verifyPssFunction: RsaVerifyPssFunction

  public init(library: ReallyMeRustCAbiLibrary) throws(ReallyMeCryptoError) {
    verifyPkcs1v15Function = try library.loadRsaVerifyPkcs1v15()
    verifyPssFunction = try library.loadRsaVerifyPss()
  }

  public func verify(
    algorithm: ReallyMeSignatureAlgorithm,
    signature: [UInt8],
    message: [UInt8],
    publicKeyDer: [UInt8],
    publicKeyEncoding: ReallyMeRsaPublicKeyDerEncoding
  ) throws(ReallyMeCryptoError) {
    if let suite = pkcs1v15Suite(for: algorithm) {
      return try verifyPkcs1v15(
        suite: suite,
        signature: signature,
        message: message,
        publicKeyDer: publicKeyDer,
        publicKeyEncoding: publicKeyEncoding
      )
    }
    if let suite = pssSuite(for: algorithm) {
      return try verifyPss(
        suite: suite,
        signature: signature,
        message: message,
        publicKeyDer: publicKeyDer,
        publicKeyEncoding: publicKeyEncoding
      )
    }
    throw ReallyMeCryptoError.unsupportedAlgorithm
  }

  private func verifyPkcs1v15(
    suite: RsaPkcs1v15Suite,
    signature: [UInt8],
    message: [UInt8],
    publicKeyDer: [UInt8],
    publicKeyEncoding: ReallyMeRsaPublicKeyDerEncoding
  ) throws(ReallyMeCryptoError) {
    let status = publicKeyDer.withUnsafeBufferPointer { publicKeyBuffer in
      message.withUnsafeBufferPointer { messageBuffer in
        signature.withUnsafeBufferPointer { signatureBuffer in
          verifyPkcs1v15Function(
            publicKeyBuffer.baseAddress,
            publicKeyDer.count,
            publicKeyEncoding.rawValue,
            suite.hashSuite,
            messageBuffer.baseAddress,
            message.count,
            signatureBuffer.baseAddress,
            signature.count
          )
        }
      }
    }

    try ReallyMeRustCAbiStatus.throwIfError(status)
  }

  private func verifyPss(
    suite: RsaPssSuite,
    signature: [UInt8],
    message: [UInt8],
    publicKeyDer: [UInt8],
    publicKeyEncoding: ReallyMeRsaPublicKeyDerEncoding
  ) throws(ReallyMeCryptoError) {
    let status = publicKeyDer.withUnsafeBufferPointer { publicKeyBuffer in
      message.withUnsafeBufferPointer { messageBuffer in
        signature.withUnsafeBufferPointer { signatureBuffer in
          verifyPssFunction(
            publicKeyBuffer.baseAddress,
            publicKeyDer.count,
            publicKeyEncoding.rawValue,
            suite.messageHashSuite,
            suite.mgf1HashSuite,
            suite.saltLength,
            messageBuffer.baseAddress,
            message.count,
            signatureBuffer.baseAddress,
            signature.count
          )
        }
      }
    }

    try ReallyMeRustCAbiStatus.throwIfError(status)
  }
}
