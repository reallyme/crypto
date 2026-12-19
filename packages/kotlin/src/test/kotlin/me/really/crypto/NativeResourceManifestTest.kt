// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import com.google.protobuf.InvalidProtocolBufferException
import me.really.crypto.packaging.v1.NativeLibrary
import me.really.crypto.packaging.v1.NativeManifest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class NativeResourceManifestTest {
    private val linux =
        NativeLibrary
            .newBuilder()
            .setPath("linux-x86_64/libcrypto_ffi.so")
            .setSha256("a".repeat(64))
            .setSize(123)
            .build()
    private val mac = linux.toBuilder().setPath("macos-aarch64/libcrypto_ffi.dylib").build()

    private fun manifest(vararg entries: NativeLibrary): NativeManifest.Builder =
        NativeManifest
            .newBuilder()
            .setSchemaVersion(1)
            .setCommitSha("b".repeat(40))
            .setPackageName("reallyme-crypto-native")
            .addAllEntries(entries.toList())

    @Test
    fun acceptsOnlyOrderedUniquePlatforms() {
        val bytes = manifest(linux, mac).build().toByteArray()
        assertEquals(listOf(linux, mac), readNativeManifest(bytes.inputStream()))
        for (invalid in listOf(
            manifest(),
            manifest(mac, linux),
            manifest(linux, linux),
            manifest(linux).setSchemaVersion(2),
            manifest(linux).setPackageName("other"),
            manifest(linux).setCommitSha("local"),
            manifest(linux.toBuilder().setPath("../libcrypto_ffi.so").build()),
            manifest(linux.toBuilder().setSize(0).build()),
            manifest(linux.toBuilder().setSize(-1).build()),
            manifest(linux.toBuilder().setSize(536_870_913).build()),
            manifest(linux.toBuilder().setSha256("Z".repeat(64)).build()),
        )) {
            assertTrue(readNativeManifest(invalid.build().toByteArray().inputStream()).isEmpty())
        }
    }

    @Test
    fun rejectsNoncanonicalAndTruncatedInput() {
        val bytes = manifest(linux).build().toByteArray()
        assertTrue(readNativeManifest((bytes + byteArrayOf(8, 1)).inputStream()).isEmpty())
        assertTrue(readNativeManifest((bytes + byteArrayOf(40, 1)).inputStream()).isEmpty())
        assertTrue(readNativeManifest(ByteArray(65_537).inputStream()).isEmpty())
        assertFailsWith<InvalidProtocolBufferException> {
            readNativeManifest(bytes.copyOf(bytes.size - 1).inputStream())
        }
    }

    @Test
    fun rejectsLibraryBeyondDeclaredSize() {
        val bytes = byteArrayOf(1, 2, 3)
        assertContentEquals(bytes, readBoundedResource(bytes.inputStream(), bytes.size))
        assertNull(readBoundedResource(bytes.inputStream(), bytes.size - 1))
        assertNull(readBoundedResource(bytes.inputStream(), Int.MAX_VALUE))
    }
}
