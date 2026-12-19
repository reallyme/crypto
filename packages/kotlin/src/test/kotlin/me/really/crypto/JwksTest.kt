// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class JwksTest {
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

        val inconsistent = object : List<ReallyMeJwkDocument> by keys {
            override val size: Int = 1
        }
        assertFailsWith<ReallyMeCryptoException.InvalidInput> { ReallyMeJwks(inconsistent) }
    }
}
