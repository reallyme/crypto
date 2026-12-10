// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.protobuf.ByteString
import me.really.crypto.v1.CryptoAlgorithmIdentifier
import me.really.crypto.v1.CryptoErrorReason
import me.really.crypto.v1.CryptoHkdfDeriveRequest
import me.really.crypto.v1.CryptoOperationRequest
import me.really.crypto.v1.CryptoOperationResponse
import me.really.crypto.v1.CryptoShakeExpandRequest
import me.really.crypto.v1.KdfAlgorithm
import me.really.crypto.v1.ShakeAlgorithm
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

class ReallyMeCryptoHashKdfConformanceTest : ReallyMeCryptoTestSupport() {
    @Test
    fun nistShakeThroughThePublicBinaryApi() {
        loadCryptoProviderForTest()
        val corpora =
            listOf(
                Triple(ShakeAlgorithm.SHAKE_ALGORITHM_SHAKE128, "shake-128", 269),
                Triple(ShakeAlgorithm.SHAKE_ALGORITHM_SHAKE256, "shake-256", 41),
            )
        for ((algorithm, directory, count) in corpora) {
            val cases =
                externalCases("nist-acvp/hash/$directory/internalProjection.json").filter {
                    it.get("len").asInt % 8 == 0 && it.get("outLen").asInt % 8 == 0
                }
            assertEquals(count, cases.size)
            for (vector in cases) {
                val caseId = "NIST case ${vector.get("tcId").asInt}"
                val input = bytes(vector.get("msg").asString)
                val expected = bytes(vector.get("md").asString)
                assertEquals(vector.get("len").asInt / 8, input.size, caseId)
                assertEquals(vector.get("outLen").asInt / 8, expected.size, caseId)
                val expand =
                    CryptoShakeExpandRequest
                        .newBuilder()
                        .setAlgorithm(algorithm)
                        .setInput(ByteString.copyFrom(input))
                        .setOutputLength(expected.size)
                val response = execute(CryptoOperationRequest.newBuilder().setShakeExpand(expand))
                assertEquals(algorithm, response.result.shakeExpand.algorithm, caseId)
                assertContentEquals(
                    expected,
                    response.result.shakeExpand.output
                        .toByteArray(),
                    caseId,
                )
            }
        }
    }

    @Test
    fun wycheproofHkdfSha512ThroughThePublicBinaryApi() {
        loadCryptoProviderForTest()
        val cases = externalCases("wycheproof/hkdf_sha512_test.json")
        assertEquals(83, cases.size)
        val algorithm = KdfAlgorithm.KDF_ALGORITHM_HKDF_SHA512
        val wireWidths = setOf(16, 24, 32, 48, 64)
        var admitted = 0
        for (vector in cases) {
            val caseId = "Wycheproof case ${vector.get("tcId").asInt}"
            val width = vector.get("size").asInt
            val derive =
                CryptoHkdfDeriveRequest
                    .newBuilder()
                    .setAlgorithm(CryptoAlgorithmIdentifier.newBuilder().setKdf(algorithm))
                    .setInputKeyMaterial(ByteString.copyFrom(bytes(vector.get("ikm").asString)))
                    .setSalt(ByteString.copyFrom(bytes(vector.get("salt").asString)))
                    .setInfo(ByteString.copyFrom(bytes(vector.get("info").asString)))
                    .setOutputLength(width)
            val response = execute(CryptoOperationRequest.newBuilder().setHkdfDerive(derive))
            if (width in wireWidths) {
                assertEquals("valid", vector.get("result").asString, caseId)
                assertEquals(algorithm, response.result.hkdfDerive.algorithm.kdf, caseId)
                assertContentEquals(
                    bytes(vector.get("okm").asString),
                    response.result.hkdfDerive.outputKeyMaterial
                        .toByteArray(),
                    caseId,
                )
                admitted += 1
            } else {
                assertEquals(
                    CryptoErrorReason.CRYPTO_ERROR_REASON_PRIMITIVE_INVALID_PARAMETER,
                    response.error.primitive.reason,
                    caseId,
                )
            }
        }
        assertEquals(30, admitted)
    }

    private fun execute(request: CryptoOperationRequest.Builder): CryptoOperationResponse =
        CryptoOperationResponse.parseFrom(ReallyMeCrypto.processOperationResponse(request.build().toByteArray()))

    private fun externalCases(path: String): List<JsonObject> {
        val json = Files.readString(Path.of("..", "..", "vectors", "external", path))
        return JsonParser.parseString(json).asJsonObject.getAsJsonArray("testGroups").flatMap { group ->
            group.asJsonObject.getAsJsonArray("tests").map { it.asJsonObject }
        }
    }
}
