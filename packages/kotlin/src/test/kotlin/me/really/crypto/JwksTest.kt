// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class JwksTest {
    @Test
    fun extensionMembersCountTowardTheSetLimit() {
        val extensions = ('a'..'o').joinToString(",") { """"$it":null""" }
        assertEquals(emptyList(), ReallyMeJwk.fromJwksJson("""{"keys":[],$extensions}"""))
        assertFailsWith<ReallyMeCryptoException.InvalidInput> {
            ReallyMeJwk.fromJwksJson("""{"keys":[],$extensions,"extra":null}""")
        }
    }

    @Test
    fun textLimitCountsUtf8BytesBeforeCanonicalization() {
        val document = """{"keys":[],"x-note":"é水🔑"}"""
        val exact = document + " ".repeat(1_048_576 - document.encodeToByteArray().size)
        assertEquals(emptyList(), ReallyMeJwk.fromJwksJson(exact))
        assertFailsWith<ReallyMeCryptoException.InvalidInput> { ReallyMeJwk.fromJwksJson(exact + " ") }
        for (surrogate in listOf('\uD800', '\uDC00')) {
            assertFailsWith<ReallyMeCryptoException.InvalidInput> {
                ReallyMeJwk.fromJwksJson(document.replace("é", surrogate.toString()))
            }
        }
    }

    @Test
    fun canonicalEncodingRejectsContradictoryProfileAndCoordinates() {
        val key = ReallyMeJwkDocument(ReallyMeJwkAlgorithm.ED25519, "OKP", "EdDSA", "sig", "Ed25519", "x", null, null)
        for (invalid in listOf(key.copy(alg = "ES256"), key.copy(y = "unexpected"))) {
            assertFailsWith<ReallyMeCryptoException.InvalidInput> { ReallyMeJwk.toJcs(invalid) }
            assertFailsWith<ReallyMeCryptoException.InvalidInput> { ReallyMeJwk.publicKeyBytes(invalid) }
        }
    }

    @Test
    fun typedDocumentRejectsOversizedCoordinatesBeforeDecoding() {
        val key =
            ReallyMeJwkDocument(
                ReallyMeJwkAlgorithm.ED25519,
                "OKP",
                "EdDSA",
                "sig",
                "Ed25519",
                "A".repeat(1_048_576),
                null,
                null,
            )
        assertFailsWith<ReallyMeCryptoException.InvalidInput> { ReallyMeJwk.publicKeyBytes(key) }
    }

    @Test
    fun boundedSnapshotCannotBeChangedByCaller() {
        val key = ReallyMeJwkDocument(ReallyMeJwkAlgorithm.P256, "EC", "ES256", "sig", "P-256", "x", "y", null)
        val keys = MutableList(1024) { key }
        val set = ReallyMeJwks(keys)
        keys.add(key)
        assertEquals(1024, set.keys.size)
        assertEquals(set, ReallyMeJwks(set.keys))
        assertFailsWith<ReallyMeCryptoException.InvalidInput> { ReallyMeJwks(keys) }
        assertFailsWith<UnsupportedOperationException> { (set.keys as MutableList).clear() }

        val inconsistent =
            object : List<ReallyMeJwkDocument> by keys {
                override val size: Int = 1
            }
        assertFailsWith<ReallyMeCryptoException.InvalidInput> { ReallyMeJwks(inconsistent) }
    }
}
