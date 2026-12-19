// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import java.net.URI
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.attribute.AclFileAttributeView
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermission
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RustNativeProviderPermissionTest {
    @Test
    fun ownerOnlyPermissionChecksFailClosedWithoutPosixOrAclSupport() {
        val tempDirectory = Files.createTempDirectory("reallyme-zipfs-perm-test-")
        val archivePath = tempDirectory.resolve("unverifiable.zip")
        try {
            val zipUri = URI.create("jar:${archivePath.toUri()}")
            FileSystems.newFileSystem(zipUri, mapOf("create" to "true")).use { zipFs ->
                val entry = zipFs.getPath("/libcrypto_ffi.so")
                Files.write(entry, byteArrayOf(1, 2, 3, 4))
                assertNull(Files.getFileAttributeView(entry, PosixFileAttributeView::class.java))
                assertNull(Files.getFileAttributeView(entry, AclFileAttributeView::class.java))

                val expected =
                    setOf(
                        PosixFilePermission.OWNER_READ,
                        PosixFilePermission.OWNER_WRITE,
                        PosixFilePermission.OWNER_EXECUTE,
                    )
                assertFalse(RustNativeLoader.applyOwnerOnlyPermissions(entry, expected))
                assertFalse(RustNativeLoader.hasExpectedOwnerOnlyPermissions(entry, expected))
            }
        } finally {
            Files.deleteIfExists(archivePath)
            Files.deleteIfExists(tempDirectory)
        }
    }

    @Test
    fun ownerOnlyPermissionChecksAcceptOwnerOnlyPosixAndRejectGroupReadable() {
        val tempDirectory = Files.createTempDirectory("reallyme-posix-perm-test-")
        val tempFile = tempDirectory.resolve("libcrypto_ffi.dylib")
        try {
            Files.write(tempFile, byteArrayOf(1, 2, 3, 4))
            val posixView = Files.getFileAttributeView(tempFile, PosixFileAttributeView::class.java) ?: return
            val expected =
                setOf(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.OWNER_EXECUTE,
                )
            assertTrue(RustNativeLoader.applyOwnerOnlyPermissions(tempFile, expected))
            assertTrue(RustNativeLoader.hasExpectedOwnerOnlyPermissions(tempFile, expected))

            posixView.setPermissions(expected + PosixFilePermission.GROUP_READ)
            assertFalse(RustNativeLoader.hasExpectedOwnerOnlyPermissions(tempFile, expected))
        } finally {
            Files.deleteIfExists(tempFile)
            Files.deleteIfExists(tempDirectory)
        }
    }
}
