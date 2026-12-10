// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import ReallyMeCryptoProto

extension ReallyMeCrypto {
  /// Returns the platform-reported Secure Enclave capability without accessing keys
  /// or prompting the user. Key operations still enforce their own hardware and
  /// authentication policy.
  public static func platformKeyCapabilities() -> ReallyMeProtoCryptoPlatformKeyCapabilitiesResult {
    platformKeyCapabilities(secureEnclaveAvailable: SecureEnclave.isAvailable)
  }

  static func platformKeyCapabilities(
    secureEnclaveAvailable: Bool
  ) -> ReallyMeProtoCryptoPlatformKeyCapabilitiesResult {
    let availability: ReallyMeProtoPlatformKeyAvailability =
      secureEnclaveAvailable ? .available : .unavailable
    var provider = ReallyMeProtoPlatformKeyProviderCapability()
    provider.provider = .appleKeychain
    provider.securityLevel = .secureEnclave
    provider.hardwareAvailability = availability
    provider.operations = [
      capability(.p256Signing, compiled: true, availability: availability),
      capability(.p256KeyAgreement, compiled: true, availability: availability),
      capability(.p256Attestation, compiled: false, availability: .unavailable),
    ]
    var result = ReallyMeProtoCryptoPlatformKeyCapabilitiesResult()
    result.providers = [provider]
    return result
  }
}

private func capability(
  _ operation: ReallyMeProtoPlatformKeyCapabilityOperation,
  compiled: Bool,
  availability: ReallyMeProtoPlatformKeyAvailability
) -> ReallyMeProtoPlatformKeyOperationCapability {
  var capability = ReallyMeProtoPlatformKeyOperationCapability()
  capability.operation = operation
  capability.compiled = compiled
  capability.availability = availability
  return capability
}
