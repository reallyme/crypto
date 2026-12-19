// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

// Reject truncated native successes before transferring derived bytes.
internal inline fun deriveKmacOutput(outputLength: Int, operation: () -> ByteArray?): ByteArray {
    ReallyMeRustNativeProvider.requireLoaded()
    return try {
        val derived = requireRustNativeBytes(operation())
        if (derived.size != outputLength) {
            derived.fill(0)
            throw ReallyMeCryptoException.ProviderFailure()
        }
        derived
    } catch (error: ReallyMeCryptoException) {
        throw error
    } catch (_: LinkageError) {
        throw ReallyMeCryptoException.ProviderFailure()
    } catch (_: RuntimeException) {
        throw ReallyMeCryptoException.ProviderFailure()
    }
}
