// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import me.really.crypto.packaging.v1.NativeLibrary
import me.really.crypto.packaging.v1.NativeManifest
import java.io.ByteArrayOutputStream
import java.io.InputStream

private const val MAX_MANIFEST_BYTES = 65_536
private const val MAX_LIBRARY_BYTES = 536_870_912
private val commitPattern = Regex("[a-f0-9]{40}")
private val digestPattern = Regex("[a-f0-9]{64}")
private val platforms =
    setOf(
        "linux-x86_64/libcrypto_ffi.so",
        "linux-aarch64/libcrypto_ffi.so",
        "macos-x86_64/libcrypto_ffi.dylib",
        "macos-aarch64/libcrypto_ffi.dylib",
        "windows-x86_64/crypto_ffi.dll",
    )

// Never preallocate a library buffer from an untrusted manifest size.
internal fun readBoundedResource(source: InputStream, limit: Int): ByteArray? {
    if (limit !in 1..MAX_LIBRARY_BYTES) return null
    val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
    val output = ByteArrayOutputStream()
    while (output.size() < limit) {
        val count = source.read(buffer, 0, minOf(buffer.size, limit - output.size()))
        if (count < 0) return output.toByteArray()
        if (count == 0) return null
        output.write(buffer, 0, count)
    }
    return if (source.read() == -1) output.toByteArray() else null
}

internal fun readNativeManifest(source: InputStream): List<NativeLibrary> {
    val bytes = readBoundedResource(source, MAX_MANIFEST_BYTES) ?: return emptyList()
    val manifest = NativeManifest.parseFrom(bytes)
    if (manifest.schemaVersion != 1 ||
        manifest.packageName != "reallyme-crypto-native" ||
        !commitPattern.matches(manifest.commitSha) ||
        manifest.entriesCount !in 1..platforms.size
    ) {
        return emptyList()
    }

    // Lite preserves unknown fields. Rebuild only the admitted fields to reject
    // ambiguous encodings, including duplicated singular fields and extensions.
    val canonical =
        NativeManifest
            .newBuilder()
            .setSchemaVersion(manifest.schemaVersion)
            .setPackageName(manifest.packageName)
            .setCommitSha(manifest.commitSha)
    var previous = ""
    for (entry in manifest.entriesList) {
        if (entry.path !in platforms ||
            entry.path <= previous ||
            entry.size !in 1..MAX_LIBRARY_BYTES ||
            !digestPattern.matches(entry.sha256)
        ) {
            return emptyList()
        }
        previous = entry.path
        canonical.addEntries(
            NativeLibrary
                .newBuilder()
                .setPath(entry.path)
                .setSize(entry.size)
                .setSha256(entry.sha256),
        )
    }
    return if (canonical.build().toByteArray().contentEquals(bytes)) manifest.entriesList else emptyList()
}
