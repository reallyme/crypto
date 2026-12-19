// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import me.really.crypto.packaging.v1.NativeLibrary
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.AclEntry
import java.nio.file.attribute.AclEntryPermission
import java.nio.file.attribute.AclEntryType
import java.nio.file.attribute.AclFileAttributeView
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermission
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.util.Locale

internal object RustNativeLoader {
    private const val RESOURCE_ROOT: String = "/me/really/crypto/native"
    private const val RESOURCE_MANIFEST_PATH: String = "$RESOURCE_ROOT/native-manifest.pb"
    private const val BUNDLED_LIBRARY_NAME: String = "crypto_ffi"

    @Volatile
    private var loaded: Boolean = false
    private var loadedLibraryPath: String? = null

    @Synchronized
    internal fun loadBundledLibraryStatus(): ReallyMeNativeStatus {
        if (loaded) {
            return ReallyMeNativeStatus.OK
        }
        if (isAndroidRuntime()) {
            return loadAndroidLibraryStatus()
        }
        return loadClasspathResourceStatus()
    }

    private fun loadAndroidLibraryStatus(): ReallyMeNativeStatus =
        try {
            System.loadLibrary(BUNDLED_LIBRARY_NAME)
            markLoadedAfterProbe(loadedPath = null)
        } catch (_: LinkageError) {
            ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
        } catch (_: SecurityException) {
            ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
        }

    private fun loadClasspathResourceStatus(): ReallyMeNativeStatus {
        val resource = platformNativeResource() ?: return ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
        val entry =
            nativeManifestEntries().singleOrNull { it.path == resource.manifestPath }
                ?: return ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
        val bytes =
            try {
                ReallyMeRustNativeProvider::class.java
                    .getResourceAsStream(resource.path)
                    ?.use { readBoundedResource(it, entry.size) }
                    ?: return ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
            } catch (_: IOException) {
                return ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
            } catch (_: SecurityException) {
                return ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
            }
        if (!verifyNativeResource(resource, bytes)) {
            return ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
        }
        val extracted = extractNativeResourceForLoad(resource, bytes)
        if (extracted == null) {
            return ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
        }

        return loadExtractedLibraryStatus(resource, extracted)
    }

    internal fun extractNativeResourceForLoad(
        resource: NativeResource,
        bytes: ByteArray,
        parentDirectory: Path? = null,
    ): Path? {
        if (!verifyNativeResource(resource, bytes)) {
            return null
        }
        var extractionDirectory: Path? = null
        var target: Path? = null
        return try {
            extractionDirectory =
                if (parentDirectory == null) {
                    Files.createTempDirectory("reallyme-crypto-native-")
                } else {
                    Files.createTempDirectory(parentDirectory, "reallyme-crypto-native-")
                }
            if (!applyOwnerOnlyPermissions(extractionDirectory, OWNER_ONLY_DIRECTORY_PERMISSIONS)) {
                cleanupExtractedLibrary(target, extractionDirectory)
                return null
            }
            target = extractionDirectory.resolve(resource.fileName)
            FileChannel.open(target, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE).use { channel ->
                val buffer = ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) {
                    channel.write(buffer)
                }
                channel.force(true)
            }
            if (!applyOwnerOnlyPermissions(target, OWNER_ONLY_FILE_PERMISSIONS)) {
                cleanupExtractedLibrary(target, extractionDirectory)
                return null
            }
            if (!verifyNativeResourceOnDisk(resource, target)) {
                cleanupExtractedLibrary(target, extractionDirectory)
                null
            } else {
                // Register directory before file: JDK DeleteOnExitHook runs in LIFO order.
                extractionDirectory.toFile().deleteOnExit()
                target.toFile().deleteOnExit()
                target
            }
        } catch (_: IOException) {
            cleanupExtractedLibrary(target, extractionDirectory)
            null
        } catch (_: SecurityException) {
            cleanupExtractedLibrary(target, extractionDirectory)
            null
        } catch (_: UnsupportedOperationException) {
            cleanupExtractedLibrary(target, extractionDirectory)
            null
        }
    }

    private fun verifyNativeResource(resource: NativeResource, bytes: ByteArray): Boolean {
        val entry =
            nativeManifestEntries().firstOrNull { it.path == resource.manifestPath }
                ?: return false
        if (entry.size != bytes.size) {
            return false
        }
        return try {
            sha256Hex(bytes) == entry.sha256
        } catch (_: NoSuchAlgorithmException) {
            false
        }
    }

    private fun nativeManifestEntries(): List<NativeLibrary> =
        try {
            ReallyMeRustNativeProvider::class.java
                .getResourceAsStream(RESOURCE_MANIFEST_PATH)
                ?.use { readNativeManifest(it) }
                .orEmpty()
        } catch (_: IOException) {
            emptyList()
        } catch (_: SecurityException) {
            emptyList()
        }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return hexLower(digest)
    }

    internal fun verifyNativeResourceOnDisk(resource: NativeResource, path: Path): Boolean {
        val entry =
            nativeManifestEntries().firstOrNull { it.path == resource.manifestPath }
                ?: return false
        return try {
            if (Files.size(path) != entry.size.toLong()) {
                return false
            }
            sha256Hex(path) == entry.sha256
        } catch (_: IOException) {
            false
        } catch (_: SecurityException) {
            false
        } catch (_: NoSuchAlgorithmException) {
            false
        }
    }

    private fun sha256Hex(path: Path): String {
        val digest = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path).use { source ->
            val buffer = ByteArray(FILE_HASH_BUFFER_BYTES)
            var read = source.read(buffer)
            while (read >= 0) {
                digest.update(buffer, 0, read)
                read = source.read(buffer)
            }
        }
        return hexLower(digest.digest())
    }

    private fun hexLower(bytes: ByteArray): String {
        val out = StringBuilder(bytes.size * 2)
        for (byte in bytes) {
            val value = byte.toInt() and 0xff
            out.append(HEX_DIGITS[value ushr 4])
            out.append(HEX_DIGITS[value and 0x0f])
        }
        return out.toString()
    }

    internal fun validateExtractedLibraryForLoad(resource: NativeResource, path: Path): Path? {
        return try {
            if (Files.isSymbolicLink(path)) {
                return null
            }
            val loadedPath = path.toRealPath()
            if (!Files.isRegularFile(loadedPath, LinkOption.NOFOLLOW_LINKS)) {
                return null
            }
            val loadedParent = loadedPath.parent ?: return null
            if (!hasExpectedOwnerOnlyPermissions(loadedParent, OWNER_ONLY_DIRECTORY_PERMISSIONS) ||
                !hasExpectedOwnerOnlyPermissions(loadedPath, OWNER_ONLY_FILE_PERMISSIONS) ||
                !verifyNativeResourceOnDisk(resource, loadedPath)
            ) {
                return null
            }
            loadedPath
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        } catch (_: UnsupportedOperationException) {
            null
        }
    }

    private fun loadExtractedLibraryStatus(resource: NativeResource, path: Path): ReallyMeNativeStatus {
        return try {
            val loadedPath = validateExtractedLibraryForLoad(resource, path)
            if (loadedPath == null) {
                cleanupExtractedLibrary(path, path.parent)
                return ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
            }
            // Keep the final on-disk digest and permission verification directly
            // adjacent to loading. Java cannot provide an fd-backed System.load,
            // so minimizing this interval is the strongest portable contract.
            System.load(loadedPath.toString())
            val status = markLoadedAfterProbe(loadedPath.toString())
            if (status != ReallyMeNativeStatus.OK) {
                cleanupExtractedLibrary(path, path.parent)
            }
            status
        } catch (_: LinkageError) {
            cleanupExtractedLibrary(path, path.parent)
            ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
        } catch (_: SecurityException) {
            cleanupExtractedLibrary(path, path.parent)
            ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
        } catch (_: IOException) {
            cleanupExtractedLibrary(path, path.parent)
            ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
        }
    }

    internal fun applyOwnerOnlyPermissions(path: Path, expected: Set<PosixFilePermission>): Boolean {
        val posixView =
            Files.getFileAttributeView(path, PosixFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS)
        if (posixView != null) {
            return try {
                posixView.setPermissions(expected)
                posixView.readAttributes().permissions() == expected
            } catch (_: UnsupportedOperationException) {
                false
            } catch (_: IOException) {
                false
            } catch (_: SecurityException) {
                false
            }
        }
        val aclView =
            Files.getFileAttributeView(path, AclFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS)
                ?: return false
        return try {
            val owner = aclView.owner
            val ownerEntry =
                AclEntry
                    .newBuilder()
                    .setType(AclEntryType.ALLOW)
                    .setPrincipal(owner)
                    .setPermissions(AclEntryPermission.entries.toSet())
                    .build()
            aclView.acl = listOf(ownerEntry)
            hasExpectedOwnerOnlyAcl(aclView)
        } catch (_: UnsupportedOperationException) {
            false
        } catch (_: IOException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    internal fun hasExpectedOwnerOnlyPermissions(path: Path, expected: Set<PosixFilePermission>): Boolean {
        val posixView =
            Files.getFileAttributeView(path, PosixFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS)
        if (posixView != null) {
            return try {
                posixView.readAttributes().permissions() == expected
            } catch (_: UnsupportedOperationException) {
                false
            } catch (_: IOException) {
                false
            } catch (_: SecurityException) {
                false
            }
        }
        val aclView =
            Files.getFileAttributeView(path, AclFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS)
                ?: return false
        return try {
            hasExpectedOwnerOnlyAcl(aclView)
        } catch (_: UnsupportedOperationException) {
            false
        } catch (_: IOException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    private fun hasExpectedOwnerOnlyAcl(aclView: AclFileAttributeView): Boolean {
        val owner = aclView.owner
        val entries = aclView.acl
        return entries.isNotEmpty() &&
            entries.all { entry -> entry.type() == AclEntryType.ALLOW && entry.principal() == owner }
    }

    private fun cleanupExtractedLibrary(target: Path?, directory: Path?) {
        try {
            if (target != null) {
                Files.deleteIfExists(target)
            }
            if (directory != null) {
                Files.deleteIfExists(directory)
            }
        } catch (_: IOException) {
        } catch (_: SecurityException) {
        }
    }

    @Synchronized
    internal fun loadLibraryStatus(path: String): ReallyMeNativeStatus {
        if (!ReallyMeRustNativeProvider.isAbsolutePath(path)) {
            return ReallyMeNativeStatus.INVALID_INPUT
        }
        val canonicalPath =
            try {
                val file = File(path)
                if (!file.isFile) {
                    return ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
                }
                file.canonicalPath
            } catch (_: IOException) {
                return ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
            } catch (_: SecurityException) {
                return ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
            }
        if (loaded) {
            return if (loadedLibraryPath == canonicalPath) {
                ReallyMeNativeStatus.OK
            } else {
                ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
            }
        }
        return try {
            System.load(canonicalPath)
            markLoadedAfterProbe(canonicalPath)
        } catch (_: LinkageError) {
            ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
        } catch (_: SecurityException) {
            ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
        }
    }

    internal fun requireLoaded() {
        if (!loaded) {
            throw ReallyMeCryptoException.ProviderFailure()
        }
    }

    private fun markLoadedAfterProbe(loadedPath: String?): ReallyMeNativeStatus =
        if (ReallyMeRustNativeProvider.probeAbi() == KOTLIN_RESULT_ABI_VERSION) {
            loaded = true
            loadedLibraryPath = loadedPath
            ReallyMeNativeStatus.OK
        } else {
            ReallyMeNativeStatus.PROVIDER_UNAVAILABLE
        }

    internal fun platformNativeResource(
        osName: String? = System.getProperty("os.name"),
        osArch: String? = System.getProperty("os.arch"),
        androidRuntime: Boolean = isAndroidRuntime(),
    ): NativeResource? {
        if (androidRuntime) {
            return null
        }
        val os = normalizedOs(osName) ?: return null
        val arch = normalizedArch(osArch) ?: return null
        val fileName = nativeLibraryFileName(os)
        return NativeResource(
            fileName = fileName,
            path = "$RESOURCE_ROOT/$os-$arch/$fileName",
            manifestPath = "$os-$arch/$fileName",
        )
    }

    internal fun normalizedOs(osName: String?): String? {
        val value = osName?.lowercase(Locale.ROOT) ?: return null
        return when {
            value.contains("mac") || value.contains("darwin") -> "macos"
            value.contains("linux") -> "linux"
            value.contains("windows") -> "windows"
            else -> null
        }
    }

    internal fun normalizedArch(osArch: String?): String? =
        when (osArch?.lowercase(Locale.ROOT)) {
            "aarch64", "arm64" -> "aarch64"
            "amd64", "x86_64" -> "x86_64"
            else -> null
        }

    internal fun isAndroidRuntime(): Boolean =
        try {
            // Android framework classes live on the boot class path. The null
            // loader cannot see application classes, unlike mutable JVM system
            // properties or the thread context loader. A desktop process must not
            // select System.loadLibrary and bypass the bundled manifest check.
            Class.forName("android.os.Build", false, null)
            true
        } catch (_: ClassNotFoundException) {
            false
        } catch (_: LinkageError) {
            false
        } catch (_: SecurityException) {
            false
        }

    private fun nativeLibraryFileName(os: String): String =
        when (os) {
            "macos" -> "libcrypto_ffi.dylib"
            "windows" -> "crypto_ffi.dll"
            else -> "libcrypto_ffi.so"
        }

    internal data class NativeResource(val fileName: String, val path: String, val manifestPath: String)

    private const val HEX_DIGITS: String = "0123456789abcdef"
    private const val FILE_HASH_BUFFER_BYTES: Int = 8192
    private val OWNER_ONLY_DIRECTORY_PERMISSIONS: Set<PosixFilePermission> =
        setOf(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE,
            PosixFilePermission.OWNER_EXECUTE,
        )
    private val OWNER_ONLY_FILE_PERMISSIONS: Set<PosixFilePermission> =
        setOf(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE,
        )
}
