// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import ReallyMeCryptoProto

public struct ReallyMeCryptoWireError: Equatable, Sendable {
  public let branch: ReallyMeCryptoWireErrorBranch
  public let reason: ReallyMeCryptoProto.ReallyMeProtoCryptoErrorReason

  public var reasonCode: Int {
    reason.rawValue
  }

  public static func tryNew(
    branch: ReallyMeCryptoWireErrorBranch,
    reason: ReallyMeCryptoProto.ReallyMeProtoCryptoErrorReason
  ) throws(ReallyMeCryptoWireErrorValidationError) -> ReallyMeCryptoWireError {
    if reason == .unspecified {
      throw ReallyMeCryptoWireErrorValidationError.unspecifiedReason
    }
    guard
      ReallyMeCryptoProtoAdapters.reasonCodeMatchesBranch(
        branch: branch,
        reasonCode: reason.rawValue
      )
    else {
      if case .UNRECOGNIZED = reason {
        throw ReallyMeCryptoWireErrorValidationError.reasonCodeOutOfRange
      }
      throw ReallyMeCryptoWireErrorValidationError.branchReasonMismatch
    }
    return ReallyMeCryptoWireError(uncheckedBranch: branch, reason: reason)
  }

  init(
    uncheckedBranch branch: ReallyMeCryptoWireErrorBranch,
    reason: ReallyMeCryptoProto.ReallyMeProtoCryptoErrorReason
  ) {
    self.branch = branch
    self.reason = reason
  }
}

public enum ReallyMeCryptoProtoAdapters {}
