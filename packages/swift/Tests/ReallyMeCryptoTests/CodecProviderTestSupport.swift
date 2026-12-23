// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCodec
import ReallyMeCrypto

enum TestCodecError: Error {
  case initializationFailed
  case installationFailed
}

private let testCodec: Result<ReallyMeCodec, TestCodecError> = {
  let codec: ReallyMeCodec
  do {
    if let libraryPath = ProcessInfo.processInfo.environment["REALLYME_CODEC_FFI_LIBRARY_PATH"],
      !libraryPath.isEmpty
    {
      codec = try ReallyMeCodec(
        rustCAbiLibrary: ReallyMeCodecRustCAbiLibrary(path: libraryPath)
      )
    } else {
      codec = try ReallyMeCodec()
    }
  } catch {
    return .failure(.initializationFailed)
  }
  do {
    try ReallyMeCryptoCodecProvider.install(codec)
    return .success(codec)
  } catch {
    return .failure(.installationFailed)
  }
}()

@discardableResult
func installReallyMeCodecProviderForTest() throws(TestCodecError) -> ReallyMeCodec {
  try testCodec.get()
}
