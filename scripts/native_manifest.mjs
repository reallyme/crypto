// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { create, toBinary } from "../contracts/native/node_modules/@bufbuild/protobuf/dist/esm/index.js";
import { NativeLibrarySchema, NativeManifestSchema } from "../contracts/native/gen/reallyme/crypto/packaging/v1/native_resources_pb.js";

const resource = /^(?:(?:linux-(?:aarch64|x86_64)|arm64-v8a|armeabi-v7a|x86|x86_64)\/libcrypto_ffi\.so|macos-(?:aarch64|x86_64)\/libcrypto_ffi\.dylib|windows-x86_64\/crypto_ffi\.dll)$/u;

// Packaging and verification independently hash their inputs. Both emit the
// same bytes, so comparison rejects duplicate fields and unrecognized data.
export function nativeManifestBytes(commitSha, libraries) {
  if (typeof commitSha !== "string" || !/^[a-f0-9]{40}$/u.test(commitSha) ||
      !Array.isArray(libraries) || !libraries.length || libraries.length > 5) {
    throw new TypeError("invalid native manifest identity");
  }
  const paths = new Set();
  const entries = libraries.map(({ path, sha256, size }) => {
    if (typeof path !== "string" || !resource.test(path) || paths.has(path) ||
        typeof sha256 !== "string" || !/^[a-f0-9]{64}$/u.test(sha256) ||
        !Number.isSafeInteger(size) || size < 1 || size > 536_870_912) {
      throw new TypeError("invalid native library entry");
    }
    paths.add(path);
    return create(NativeLibrarySchema, { path, sha256, size });
  });
  entries.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  return toBinary(NativeManifestSchema, create(NativeManifestSchema, {
    schemaVersion: 1, packageName: "reallyme-crypto-native", commitSha, entries,
  }));
}
