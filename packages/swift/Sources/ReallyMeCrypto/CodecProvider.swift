// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCodec
#if canImport(os)
  import os
#else
  import Synchronization
#endif

final class ReallyMeCryptoCodecProviderStorage: Sendable {
  // Apple platforms use the back-deployable lock required by the package's
  // macOS 13 and iOS 16 minimums. Linux has no `os` module, so SwiftPM source
  // validation uses the standard-library mutex instead. Both locks enforce
  // Sendable state ownership without a concurrency escape hatch.
  #if canImport(os)
    private let codec = OSAllocatedUnfairLock<ReallyMeCodec?>(initialState: nil)
  #else
    private let codec = Mutex<ReallyMeCodec?>(nil)
  #endif

  func installIfAbsent(_ installedCodec: ReallyMeCodec) -> Bool {
    codec.withLock { value in
      guard value == nil else { return false }
      value = installedCodec
      return true
    }
  }

  func requireCodec() throws(ReallyMeCryptoError) -> ReallyMeCodec {
    let installed = codec.withLock { value in value }
    guard let installed else {
      throw ReallyMeCryptoError.providerFailure
    }
    return installed
  }
}

func mapCodecError(_ error: Error) -> ReallyMeCryptoError {
  guard let codecError = error as? ReallyMeCodecError else {
    return .providerFailure
  }
  // Codec uses the same schema category for local errors and wire failures
  // carrying a reason and origin. Project both onto Crypto's stable errors.
  switch codecError.category {
  case .unsupportedPlatform:
    return .unsupportedPlatform
  case .dynamicLibraryNotFound:
    return .dynamicLibraryNotFound
  case .dynamicLibraryLoadFailed:
    return .dynamicLibraryLoadFailed
  case .symbolNotFound:
    return .symbolNotFound
  case .invalidInput:
    return .invalidInput
  // Crypto does not expose Codec's finer input taxonomy; keep the public
  // failure stable without leaking the rejected representation.
  case .nonCanonical, .unsupportedIpldValue:
    return .invalidInput
  // Missing provider capability fails closed; an unknown codec identifier is
  // malformed caller input and must retain that distinction across lanes.
  case .providerUnavailable:
    return .unsupportedAlgorithm
  case .unsupportedCodec:
    return .invalidInput
  case .providerFailure, .unspecified, .UNRECOGNIZED:
    return .providerFailure
  }
}
