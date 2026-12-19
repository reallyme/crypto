// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#if canImport(CommonCrypto)
  import CommonCrypto
#endif
import CryptoKit

extension ReallyMePbkdf2 {
  static func deriveStandard(
    _ algorithm: ReallyMeMacAlgorithm,
    password: [UInt8],
    salt: [UInt8],
    iterations: UInt32,
    outputLength: Int
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    let hashLength: Int
    switch algorithm {
    case .hmacSha256:
      hashLength = PrimitiveWidths.hmacSha256TagLength
    case .hmacSha512:
      hashLength = PrimitiveWidths.hmacSha512TagLength
    case .hmacSha384:
      throw ReallyMeCryptoError.unsupportedAlgorithm
    }
    try validate(password: password, salt: salt, iterations: iterations, outputLength: outputLength)
    try validateWorkBudget(
      iterations: iterations, outputLength: outputLength, hashLength: hashLength)

    #if canImport(CommonCrypto)
      let prf: CCPseudoRandomAlgorithm
      switch algorithm {
      case .hmacSha256:
        prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256)
      case .hmacSha512:
        prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512)
      case .hmacSha384:
        throw ReallyMeCryptoError.unsupportedAlgorithm
      }
      var derived = [UInt8](repeating: 0, count: outputLength)
      let status: CCCryptorStatus = password.withUnsafeBytes { passwordRaw in
        salt.withUnsafeBytes { saltRaw in
          derived.withUnsafeMutableBytes { outRaw in
            let passwordPtr = passwordRaw.bindMemory(to: Int8.self).baseAddress
            let saltPtr = saltRaw.bindMemory(to: UInt8.self).baseAddress
            let outPtr = outRaw.bindMemory(to: UInt8.self).baseAddress
            return CCKeyDerivationPBKDF(
              CCPBKDFAlgorithm(kCCPBKDF2),
              passwordPtr,
              password.count,
              saltPtr,
              salt.count,
              prf,
              iterations,
              outPtr,
              outputLength
            )
          }
        }
      }
      guard status == kCCSuccess else {
        ReallyMeCryptoMemory.bestEffortClear(&derived)
        throw ReallyMeCryptoError.providerFailure
      }
      return derived
    #else
      let secret = SymmetricKey(data: password)
      return try derive(
        password: password,
        salt: salt,
        iterations: iterations,
        outputLength: outputLength,
        hashLength: hashLength,
        authenticate: { (_, message) throws(ReallyMeCryptoError) in
          switch algorithm {
          case .hmacSha256:
            return Array(HMAC<SHA256>.authenticationCode(for: message, using: secret))
          case .hmacSha512:
            return Array(HMAC<SHA512>.authenticationCode(for: message, using: secret))
          case .hmacSha384:
            throw ReallyMeCryptoError.unsupportedAlgorithm
          }
        }
      )
    #endif
  }

  private static func validateWorkBudget(
    iterations: UInt32,
    outputLength: Int,
    hashLength: Int
  ) throws(ReallyMeCryptoError) {
    guard hashLength > 0 else {
      throw ReallyMeCryptoError.invalidInput
    }
    let adjustedLength = outputLength.addingReportingOverflow(hashLength - 1)
    guard adjustedLength.overflow == false else {
      throw ReallyMeCryptoError.invalidInput
    }
    let blockCount = adjustedLength.partialValue / hashLength
    guard blockCount <= Int(UInt32.max), let blocks = UInt64(exactly: blockCount) else {
      throw ReallyMeCryptoError.invalidInput
    }
    let evaluations = UInt64(iterations).multipliedReportingOverflow(by: blocks)
    guard evaluations.overflow == false, evaluations.partialValue <= maxHmacEvaluations else {
      throw ReallyMeCryptoError.invalidInput
    }
  }

  static func derive(
    password: [UInt8],
    salt: [UInt8],
    iterations: UInt32,
    outputLength: Int,
    hashLength: Int,
    authenticate: (_ key: [UInt8], _ message: [UInt8]) throws(ReallyMeCryptoError) -> [UInt8],
    clear: (_ bytes: inout [UInt8]) -> Void = ReallyMeCryptoMemory.bestEffortClear
  ) throws(ReallyMeCryptoError) -> [UInt8] {
    try validate(password: password, salt: salt, iterations: iterations, outputLength: outputLength)
    guard hashLength > 0 else {
      throw ReallyMeCryptoError.invalidInput
    }

    let adjustedLength = outputLength.addingReportingOverflow(hashLength - 1)
    guard adjustedLength.overflow == false else {
      throw ReallyMeCryptoError.invalidInput
    }
    let blockCount = adjustedLength.partialValue / hashLength
    guard blockCount <= Int(UInt32.max) else {
      throw ReallyMeCryptoError.invalidInput
    }
    guard let blocks = UInt64(exactly: blockCount) else {
      throw ReallyMeCryptoError.invalidInput
    }
    let evaluations = UInt64(iterations).multipliedReportingOverflow(by: blocks)
    guard evaluations.overflow == false, evaluations.partialValue <= maxHmacEvaluations else {
      throw ReallyMeCryptoError.invalidInput
    }

    var derived = [UInt8]()
    derived.reserveCapacity(outputLength)

    do {
      for blockIndex in 1...blockCount {
        guard let blockIndex32 = UInt32(exactly: blockIndex) else {
          throw ReallyMeCryptoError.invalidInput
        }
        var blockInput = salt
        blockInput.append(UInt8((blockIndex32 >> 24) & 0xff))
        blockInput.append(UInt8((blockIndex32 >> 16) & 0xff))
        blockInput.append(UInt8((blockIndex32 >> 8) & 0xff))
        blockInput.append(UInt8(blockIndex32 & 0xff))

        defer { clear(&blockInput) }
        var previous = try authenticate(password, blockInput)
        guard previous.count == hashLength else {
          clear(&previous)
          throw ReallyMeCryptoError.providerFailure
        }
        var block = previous
        defer {
          clear(&previous)
          clear(&block)
        }

        if iterations > 1 {
          for _ in 1..<iterations {
            var next = try authenticate(password, previous)
            guard next.count == hashLength else {
              clear(&next)
              throw ReallyMeCryptoError.providerFailure
            }
            clear(&previous)
            previous = next
            for index in block.indices {
              block[index] ^= previous[index]
            }
          }
        }

        guard derived.count <= outputLength else {
          throw ReallyMeCryptoError.providerFailure
        }
        let remaining = outputLength - derived.count
        derived.append(contentsOf: block.prefix(remaining))
      }
    } catch let error as ReallyMeCryptoError {
      // A provider failure after an earlier block must not leave the
      // accumulated derived key to ordinary managed-memory reclamation.
      clear(&derived)
      throw error
    } catch {
      clear(&derived)
      throw ReallyMeCryptoError.providerFailure
    }

    return derived
  }

  private static func validate(
    password: [UInt8],
    salt: [UInt8],
    iterations: UInt32,
    outputLength: Int
  ) throws(ReallyMeCryptoError) {
    guard (minInputLength...maxInputLength).contains(password.count),
      (minInputLength...maxInputLength).contains(salt.count),
      (minIterations...maxIterations).contains(iterations),
      (minOutputLength...maxOutputLength).contains(outputLength)
    else {
      throw ReallyMeCryptoError.invalidInput
    }
  }
}
