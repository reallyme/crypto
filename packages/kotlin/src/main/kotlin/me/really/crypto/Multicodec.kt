// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

public object ReallyMeMulticodec {
    public val publicKeyAlgorithms: List<ReallyMeMulticodecKeyAlgorithm> =
        ReallyMeMulticodecKeyAlgorithm.entries.toList()

    public fun codecName(algorithm: ReallyMeMulticodecKeyAlgorithm): String = algorithm.codecName

    public fun algorithmName(algorithm: ReallyMeMulticodecKeyAlgorithm): String = algorithm.algorithmName

    public fun prefix(algorithm: ReallyMeMulticodecKeyAlgorithm): ByteArray = algorithm.prefix()

    public fun expectedPublicKeyLength(algorithm: ReallyMeMulticodecKeyAlgorithm): Int? =
        algorithm.expectedPublicKeyLength

    public fun algorithmForCodecName(codecName: String): ReallyMeMulticodecKeyAlgorithm =
        ReallyMeMulticodecKeyAlgorithm.entries.firstOrNull { algorithm -> algorithm.codecName == codecName }
            ?: throw ReallyMeCryptoException.UnsupportedAlgorithm()

    internal fun lookupPublicKeyPrefix(bytes: ByteArray): ReallyMeMulticodecKeyAlgorithm? =
        ReallyMeMulticodecKeyAlgorithm.entries.firstOrNull { algorithm ->
            val prefix = algorithm.prefix()
            bytes.size >= prefix.size && bytes.copyOfRange(0, prefix.size).contentEquals(prefix)
        }
}
