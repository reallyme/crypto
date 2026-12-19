// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.Key

class HardwareKeyAdmissionTest {
    private class ProviderKey(private val raw: ByteArray?) : Key {
        var reads: Int = 0
            private set

        override fun getAlgorithm(): String = "AES"

        override fun getFormat(): String? = if (raw == null) null else "RAW"

        override fun getEncoded(): ByteArray? {
            reads++
            return raw
        }
    }

    @Test
    fun rejectedProviderEncodingIsReadOnceAndCleared() {
        for (raw in listOf(ByteArray(0), ByteArray(32) { 1 })) {
            val key = ProviderKey(raw)
            assertThrows(ReallyMeCryptoException.HardwareRejectedKey::class.java) { requireNonExportable(key) }
            assertEquals(1, key.reads)
            assertArrayEquals(ByteArray(raw.size), raw)
        }
    }

    @Test
    fun nonExportableKeyPassesEncodingCheck() {
        val key = ProviderKey(null)
        requireNonExportable(key)
        assertEquals(1, key.reads)
    }
}
