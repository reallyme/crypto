// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.crypto.conformance

import fr.acinq.secp256k1.Secp256k1
import kotlinx.serialization.SerializationException
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.sec.SECNamedCurves
import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.macs.KMAC
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.MLDSASigner
import java.math.BigInteger
import java.nio.file.Files
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.security.spec.RSAPublicKeySpec
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import kotlin.io.path.Path
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

internal class VectorConformanceTest : VectorConformanceTestSupport() {
    @Test
    fun fixtureReaderRejectsInvalidCountsAndMissingFields() {
        val valid = """{"alg":"a","password":"","salt":"","iterations":1,"output_len":32,"derived_key":""}"""
        assertEquals(1u, decodeFixture<Pbkdf2Vector>(valid).iterations)
        for (value in listOf("-1", "4294967296", "1.5", "null")) {
            assertFailsWith<SerializationException> {
                decodeFixture<Pbkdf2Vector>(valid.replace(":1,", ":$value,"))
            }
        }
        assertFailsWith<SerializationException> { decodeFixture<Pbkdf2Vector>("{}") }
        assertFailsWith<ArithmeticException> { UInt.MAX_VALUE.fixtureCount() }
    }

    @Test
    fun manifestListsEverySharedVector() {
        val manifest = loadVector<Manifest>("manifest.json")
        assertEquals(
            listOf(
                "p256.json",
                "p384.json",
                "p521.json",
                "ed25519.json",
                "secp256k1.json",
                "bip340_schnorr.json",
                "rsa.json",
                "x25519.json",
                "ml_dsa_44.json",
                "ml_dsa_65.json",
                "ml_dsa_87.json",
                "slh_dsa_sha2_128s.json",
                "slh_dsa_openssl_pure.json",
                "mlkem512.json",
                "mlkem768.json",
                "mlkem1024.json",
                "x_wing.json",
                "hpke.json",
                "aes128gcm.json",
                "aes192gcm.json",
                "aes256gcm.json",
                "aes256gcmsiv.json",
                "aes128kw.json",
                "aes192kw.json",
                "aes256kw.json",
                "argon2id.json",
                "kmac256.json",
                "chacha20poly1305.json",
                "hkdf.json",
                "hkdf_sha384.json",
                "hkdf_sha512.json",
                "concat_kdf.json",
                "hmac.json",
                "pbkdf2.json",
                "hashes.json",
                "operation_response.json",
                "jwk.json",
            ),
            manifest.vectors,
        )
    }

    @Test
    fun aes256GcmVectorDecryptsWithJce() {
        val vector = loadVector<AesGcmVector>("aes256gcm.json")
        val key = Base64Url.decode(vector.key)
        val nonce = Base64Url.decode(vector.nonce)
        val aad = Base64Url.decode(vector.aad)
        val expectedPlaintext = Base64Url.decode(vector.plaintext)
        val ciphertextWithTag = Base64Url.decode(vector.ciphertextWithTag)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)

        val plaintext = cipher.doFinal(ciphertextWithTag)
        assertTrue(plaintext.contentEquals(expectedPlaintext))

        val encryptingCipher = Cipher.getInstance("AES/GCM/NoPadding")
        encryptingCipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        encryptingCipher.updateAAD(aad)
        assertTrue(encryptingCipher.doFinal(expectedPlaintext).contentEquals(ciphertextWithTag))

        key.fill(0)
        expectedPlaintext.fill(0)
    }

    @Test
    fun aesKwVectorsWrapWithJce() {
        verifyAesKwVector("aes128kw.json", expectedAlgorithm = "AES-128-KW")
        verifyAesKwVector("aes192kw.json", expectedAlgorithm = "AES-192-KW")
        verifyAesKwVector("aes256kw.json", expectedAlgorithm = "AES-256-KW")
    }

    private fun verifyAesKwVector(vectorName: String, expectedAlgorithm: String) {
        val vector = loadVector<AesKwVector>(vectorName)
        val kek = Base64Url.decode(vector.kek)
        val keyData = Base64Url.decode(vector.keyData)
        val wrappedKey = Base64Url.decode(vector.wrappedKey)

        try {
            assertEquals(expectedAlgorithm, vector.alg)
            val wrappingCipher = Cipher.getInstance("AESWrap")
            wrappingCipher.init(Cipher.WRAP_MODE, SecretKeySpec(kek, "AES"))
            val wrapped = wrappingCipher.wrap(SecretKeySpec(keyData, "AES"))
            assertTrue(wrapped.contentEquals(wrappedKey))

            val unwrappingCipher = Cipher.getInstance("AESWrap")
            unwrappingCipher.init(Cipher.UNWRAP_MODE, SecretKeySpec(kek, "AES"))
            val unwrapped = unwrappingCipher.unwrap(wrappedKey, "AES", Cipher.SECRET_KEY)
            assertTrue(unwrapped.encoded.contentEquals(keyData))

            val tampered = wrappedKey.copyOf()
            tampered[0] = (tampered[0].toInt() xor 0x01).toByte()
            assertFailsWith<GeneralSecurityException> {
                unwrappingCipher.unwrap(tampered, "AES", Cipher.SECRET_KEY)
            }
        } finally {
            kek.fill(0)
            keyData.fill(0)
        }
    }

    @Test
    fun kmac256VectorMatchesBouncyCastle() {
        val vector = loadVector<KmacVector>("kmac256.json")
        val key = Base64Url.decode(vector.key)
        val context = Base64Url.decode(vector.context)
        val customization = Base64Url.decode(vector.customization)
        val derivedKey = Base64Url.decode(vector.derivedKey)
        val outputLength = vector.outputLength.fixtureCount()

        try {
            assertEquals("KMAC256", vector.alg)
            val kmac = KMAC(256, customization)
            kmac.init(
                org.bouncycastle.crypto.params
                    .KeyParameter(key),
            )
            kmac.update(context, 0, context.size)
            val out = ByteArray(outputLength)
            kmac.doFinal(out, 0, outputLength)
            try {
                assertTrue(out.contentEquals(derivedKey))
            } finally {
                out.fill(0)
            }
        } finally {
            key.fill(0)
            derivedKey.fill(0)
        }
    }

    @Test
    fun chacha20Poly1305VectorDecryptsWithJce() {
        val vectors = loadVector<ChaCha20Poly1305Vectors>("chacha20poly1305.json")
        val vector = vectors.chacha20Poly1305
        val key = Base64Url.decode(vector.key)
        val nonce = Base64Url.decode(vector.nonce)
        val aad = Base64Url.decode(vector.aad)
        val expectedPlaintext = Base64Url.decode(vector.plaintext)
        val ciphertextWithTag = Base64Url.decode(vector.ciphertextWithTag)

        try {
            val cipher = Cipher.getInstance("ChaCha20-Poly1305")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
            cipher.updateAAD(aad)

            val plaintext = cipher.doFinal(ciphertextWithTag)
            try {
                assertTrue(plaintext.contentEquals(expectedPlaintext))
            } finally {
                plaintext.fill(0)
            }

            val encryptingCipher = Cipher.getInstance("ChaCha20-Poly1305")
            encryptingCipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
            encryptingCipher.updateAAD(aad)
            assertTrue(encryptingCipher.doFinal(expectedPlaintext).contentEquals(ciphertextWithTag))
        } finally {
            key.fill(0)
            expectedPlaintext.fill(0)
        }
    }

    @Test
    fun hashVectorsMatchJca() {
        val vector = loadVector<HashVector>("hashes.json")
        val message = Base64Url.decode(vector.message)
        val sha2 = Base64Url.decode(vector.sha2_256)
        val sha2_384 = Base64Url.decode(vector.sha2_384)
        val sha2_512 = Base64Url.decode(vector.sha2_512)
        val sha3_224 = Base64Url.decode(vector.sha3_224)
        val sha3 = Base64Url.decode(vector.sha3_256)
        val sha3_384 = Base64Url.decode(vector.sha3_384)
        val sha3_512 = Base64Url.decode(vector.sha3_512)

        assertTrue(MessageDigest.getInstance("SHA-256").digest(message).contentEquals(sha2))
        assertTrue(MessageDigest.getInstance("SHA-384").digest(message).contentEquals(sha2_384))
        assertTrue(MessageDigest.getInstance("SHA-512").digest(message).contentEquals(sha2_512))
        assertTrue(MessageDigest.getInstance("SHA3-224").digest(message).contentEquals(sha3_224))
        assertTrue(MessageDigest.getInstance("SHA3-256").digest(message).contentEquals(sha3))
        assertTrue(MessageDigest.getInstance("SHA3-384").digest(message).contentEquals(sha3_384))
        assertTrue(MessageDigest.getInstance("SHA3-512").digest(message).contentEquals(sha3_512))
    }

    @Test
    fun hmacVectorsMatchJce() {
        val vectors = loadVector<HmacVectors>("hmac.json")
        validateHmacVector(vectors.hmacSha256, "HmacSHA256", tagLength = 32)
        validateHmacVector(vectors.hmacSha384, "HmacSHA384", tagLength = 48)
        validateHmacVector(vectors.hmacSha512, "HmacSHA512", tagLength = 64)
    }

    @Test
    fun hkdfVectorsMatchBouncyCastle() {
        validateHkdfVector("hkdf.json", SHA256Digest(), "HKDF-SHA256", "SHA-256")
        validateHkdfVector("hkdf_sha384.json", SHA384Digest(), "HKDF-SHA384", "SHA-384")
        validateHkdfVector("hkdf_sha512.json", SHA512Digest(), "HKDF-SHA512", "SHA-512")
    }

    @Test
    fun pbkdf2VectorsMatchJce() {
        val vectors = loadVector<Pbkdf2Vectors>("pbkdf2.json")
        validatePbkdf2Vector(
            vectors.pbkdf2HmacSha256,
            algorithm = "PBKDF2WithHmacSHA256",
            alg = "PBKDF2-HMAC-SHA-256",
            outputLength = 32,
        )
        validatePbkdf2Vector(
            vectors.pbkdf2HmacSha512,
            algorithm = "PBKDF2WithHmacSHA512",
            alg = "PBKDF2-HMAC-SHA-512",
            outputLength = 64,
        )
    }

    @Test
    fun allVectorShapesLoadAndValidate() {
        validateP256Shape()
        validateSec1EcdsaShape("p384.json", secretKeyLength = 48, compressedLength = 49, uncompressedLength = 97)
        validateSec1EcdsaShape("p521.json", secretKeyLength = 66, compressedLength = 67, uncompressedLength = 133)
        validateEd25519Shape()
        validateSecp256k1Shape()
        validateBip340SchnorrShape()
        validateRsaShape()
        validateX25519Shape()
        validateMlDsaShape("ml_dsa_44.json", publicKeyLength = 1_312, signatureLength = 2_420)
        validateMlDsaShape("ml_dsa_65.json", publicKeyLength = 1_952, signatureLength = 3_309)
        validateMlDsaShape("ml_dsa_87.json", publicKeyLength = 2_592, signatureLength = 4_627)
        validateSlhDsaShape()
        validateMlKemShape("mlkem512.json", publicKeyLength = 800, secretKeyLength = 64)
        validateMlKemShape("mlkem768.json", publicKeyLength = 1_184, secretKeyLength = 64)
        validateMlKemShape("mlkem1024.json", publicKeyLength = 1_568, secretKeyLength = 64)
        validateXWingShape()
        validateHpkeShape()
        validateAes256GcmShape()
        validateAesKwShape("aes128kw.json", expectedAlgorithm = "AES-128-KW", kekLength = 16, keyDataLength = 16)
        validateAesKwShape("aes192kw.json", expectedAlgorithm = "AES-192-KW", kekLength = 24, keyDataLength = 16)
        validateAesKwShape("aes256kw.json", expectedAlgorithm = "AES-256-KW", kekLength = 32, keyDataLength = 32)
        validateChaCha20Poly1305Shape()
        validateHmacShape()
        validatePbkdf2Shape()
        validateKmac256Shape()
        validateHashShape()
    }

    @Test
    fun libSecp256k1ProviderMatchesSecp256k1Vector() {
        val vector = loadVector<Secp256k1Vector>("secp256k1.json")
        val secretKey = Base64Url.decode(vector.secretKey)
        val expectedPublicKey = Base64Url.decode(vector.publicKeyCompressed)

        try {
            val derivedPublicKey = LibSecp256k1Vectors.deriveSecp256k1PublicKey(secretKey)
            assertTrue(derivedPublicKey.contentEquals(expectedPublicKey))
        } finally {
            secretKey.fill(0)
        }
    }

    @Test
    fun jcaMatchesRsaVector() {
        val vector = loadVector<RsaVector>("rsa.json")
        val publicKeyDer = Base64Url.decode(vector.publicKeyDer)
        val message = Base64Url.decode(vector.message)
        val pkcs1Sha1Signature = Base64Url.decode(vector.pkcs1v15Sha1Signature)
        val pkcs1Sha256Signature = Base64Url.decode(vector.pkcs1v15Sha256Signature)
        val pssSignature = Base64Url.decode(vector.pssSha256Mgf1Sha256Signature)

        val publicKey = parsePkcs1RsaPublicKey(publicKeyDer)
        assertTrue(verifyRsaPkcs1v15("SHA1withRSA", publicKey, message, pkcs1Sha1Signature))
        assertTrue(verifyRsaPkcs1v15("SHA256withRSA", publicKey, message, pkcs1Sha256Signature))
        assertTrue(
            verifyRsaPss(
                publicKey,
                message,
                pssSignature,
                vector.pssSha256Mgf1Sha256SaltLen.fixtureCount(),
            ),
        )

        val tampered = pssSignature.copyOf()
        tampered[0] = (tampered[0].toInt() xor 0x01).toByte()
        assertFalse(
            verifyRsaPss(
                publicKey,
                message,
                tampered,
                vector.pssSha256Mgf1Sha256SaltLen.fixtureCount(),
            ),
        )
    }

    @Test
    fun bouncyCastleProviderMatchesEd25519Vector() {
        val vector = loadVector<Ed25519Vector>("ed25519.json")
        val secretKey = Base64Url.decode(vector.secretKey)
        val expectedPublicKey = Base64Url.decode(vector.publicKey)
        val message = Base64Url.decode(vector.message)
        val expectedSignature = Base64Url.decode(vector.signature)

        try {
            // Keygen KAT.
            assertTrue(BouncyCastleVectors.deriveEd25519PublicKey(secretKey).contentEquals(expectedPublicKey))
            // Ed25519 is deterministic (RFC 8032): signing must reproduce
            // the committed signature exactly.
            assertTrue(
                BouncyCastleVectors.signEd25519(secretKey, message).contentEquals(expectedSignature),
                "Ed25519 signature must match the committed KAT",
            )
            // The committed signature must verify; a tampered one must not.
            assertTrue(BouncyCastleVectors.verifyEd25519(expectedPublicKey, message, expectedSignature))
            val tampered = expectedSignature.copyOf()
            tampered[0] = (tampered[0].toInt() xor 0x01).toByte()
            assertFalse(BouncyCastleVectors.verifyEd25519(expectedPublicKey, message, tampered))
        } finally {
            secretKey.fill(0)
        }
    }

    @Test
    fun bouncyCastleProviderMatchesX25519Vector() {
        val vector = loadVector<X25519Vector>("x25519.json")
        val secretKey = Base64Url.decode(vector.secretKey)
        val publicKey = Base64Url.decode(vector.publicKey)
        val peerSecretKey = Base64Url.decode(vector.peerSecretKey)
        val peerPublicKey = Base64Url.decode(vector.peerPublicKey)
        val expectedSharedSecret = Base64Url.decode(vector.sharedSecret)

        try {
            // Keygen KAT for both sides.
            assertTrue(BouncyCastleVectors.deriveX25519PublicKey(secretKey).contentEquals(publicKey))
            assertTrue(BouncyCastleVectors.deriveX25519PublicKey(peerSecretKey).contentEquals(peerPublicKey))
            // ECDH KAT: both directions agree on the committed shared secret.
            val a = BouncyCastleVectors.x25519SharedSecret(secretKey, peerPublicKey)
            val b = BouncyCastleVectors.x25519SharedSecret(peerSecretKey, publicKey)
            assertTrue(a.contentEquals(expectedSharedSecret))
            assertTrue(b.contentEquals(expectedSharedSecret))
            a.fill(0)
            b.fill(0)
        } finally {
            secretKey.fill(0)
            peerSecretKey.fill(0)
        }
    }

    @Test
    fun bouncyCastleProviderMatchesP256Vector() {
        val vector = loadVector<P256Vector>("p256.json")
        val secretKey = Base64Url.decode(vector.secretKey)
        val expectedCompressed = Base64Url.decode(vector.publicKeyCompressed)
        val expectedUncompressed = Base64Url.decode(vector.publicKeyUncompressed)
        val peerSecretKey = Base64Url.decode(vector.peerSecretKey)
        val expectedPeerCompressed = Base64Url.decode(vector.peerPublicKeyCompressed)
        val expectedPeerUncompressed = Base64Url.decode(vector.peerPublicKeyUncompressed)
        val expectedSharedSecret = Base64Url.decode(vector.sharedSecret)

        try {
            // Keygen KAT: derived public key matches both encodings.
            assertTrue(
                BouncyCastleVectors.deriveP256PublicKey(secretKey, compressed = true).contentEquals(expectedCompressed),
            )
            assertTrue(
                BouncyCastleVectors
                    .deriveP256PublicKey(secretKey, compressed = false)
                    .contentEquals(expectedUncompressed),
            )
            assertTrue(
                BouncyCastleVectors
                    .deriveP256PublicKey(peerSecretKey, compressed = true)
                    .contentEquals(expectedPeerCompressed),
            )
            assertTrue(
                BouncyCastleVectors
                    .deriveP256PublicKey(peerSecretKey, compressed = false)
                    .contentEquals(expectedPeerUncompressed),
            )
            val sharedSecret = BouncyCastleVectors.deriveP256SharedSecret(secretKey, expectedPeerCompressed)
            val peerSharedSecret = BouncyCastleVectors.deriveP256SharedSecret(peerSecretKey, expectedCompressed)
            assertTrue(sharedSecret.contentEquals(expectedSharedSecret))
            assertTrue(peerSharedSecret.contentEquals(expectedSharedSecret))
            sharedSecret.fill(0)
            peerSharedSecret.fill(0)
        } finally {
            secretKey.fill(0)
            peerSecretKey.fill(0)
            expectedSharedSecret.fill(0)
        }
    }

    @Test
    fun bouncyCastleProviderMatchesP384AndP521Vectors() {
        verifyBouncyCastleSec1EcdsaVector("p384.json", curveName = "secp384r1")
        verifyBouncyCastleSec1EcdsaVector("p521.json", curveName = "secp521r1")
    }

    private fun verifyBouncyCastleSec1EcdsaVector(vectorName: String, curveName: String) {
        val vector = loadVector<Sec1EcdsaVector>(vectorName)
        val secretKey = Base64Url.decode(vector.secretKey)
        val expectedCompressed = Base64Url.decode(vector.publicKeyCompressed)
        val expectedUncompressed = Base64Url.decode(vector.publicKeyUncompressed)
        val message = Base64Url.decode(vector.message)
        val signature = Base64Url.decode(vector.signatureDer)

        try {
            assertTrue(
                BouncyCastleVectors
                    .deriveSec1PublicKey(curveName, secretKey, compressed = true)
                    .contentEquals(expectedCompressed),
            )
            assertTrue(
                BouncyCastleVectors
                    .deriveSec1PublicKey(curveName, secretKey, compressed = false)
                    .contentEquals(expectedUncompressed),
            )
            assertTrue(BouncyCastleVectors.verifySec1Ecdsa(curveName, expectedCompressed, message, signature))

            val tampered = signature.copyOf()
            tampered[0] = (tampered[0].toInt() xor 0x01).toByte()
            assertFalse(BouncyCastleVectors.verifySec1Ecdsa(curveName, expectedCompressed, message, tampered))
        } finally {
            secretKey.fill(0)
        }
    }

    @Test
    fun bouncyCastleProviderMatchesMlDsaVectors() {
        verifyBouncyCastleMlDsaVector("ml_dsa_44.json", MLDSAParameters.ml_dsa_44)
        verifyBouncyCastleMlDsaVector("ml_dsa_65.json", MLDSAParameters.ml_dsa_65)
        verifyBouncyCastleMlDsaVector("ml_dsa_87.json", MLDSAParameters.ml_dsa_87)
    }

    private fun verifyBouncyCastleMlDsaVector(vectorName: String, parameters: MLDSAParameters) {
        val vector = loadVector<MlDsaVector>(vectorName)
        val secretSeed = Base64Url.decode(vector.secretKey)
        val expectedPublicKey = Base64Url.decode(vector.publicKey)
        val message = Base64Url.decode(vector.message)
        val committedSignature = Base64Url.decode(vector.signature)

        try {
            assertEquals("fips-204-seed", vector.secretKeyFormat)
            val privateKey = MLDSAPrivateKeyParameters(parameters, secretSeed)
            // Keygen KAT: the seed must expand to the committed public key.
            assertTrue(privateKey.publicKey.contentEquals(expectedPublicKey))

            // Cross-implementation KAT: an independent implementation
            // (Bouncy Castle) must ACCEPT the committed deterministic
            // signature the Rust and noble oracles produced. We verify
            // rather than regenerate because Bouncy Castle may sign with
            // the hedged (randomized) variant, whereas the committed
            // signature is the deterministic one — but verification is
            // scheme-agnostic, so a conformant verifier must accept it.
            val verifier = MLDSASigner()
            verifier.init(false, privateKey.publicKeyParameters)
            verifier.update(message, 0, message.size)
            assertTrue(
                verifier.verifySignature(committedSignature),
                "$vectorName: Bouncy Castle must accept the committed ML-DSA signature",
            )

            // A tampered signature must be rejected (fail closed).
            val tampered = committedSignature.copyOf()
            tampered[0] = (tampered[0].toInt() xor 0x01).toByte()
            val tamperVerifier = MLDSASigner()
            tamperVerifier.init(false, privateKey.publicKeyParameters)
            tamperVerifier.update(message, 0, message.size)
            assertFalse(
                tamperVerifier.verifySignature(tampered),
                "$vectorName: Bouncy Castle must reject a tampered ML-DSA signature",
            )
        } finally {
            secretSeed.fill(0)
        }
    }

    @Test
    fun bouncyCastleProviderMatchesMlKemVectors() {
        verifyBouncyCastleMlKemVector("mlkem512.json", MLKEMParameters.ml_kem_512, publicKeyLength = 800)
        verifyBouncyCastleMlKemVector("mlkem768.json", MLKEMParameters.ml_kem_768, publicKeyLength = 1_184)
        verifyBouncyCastleMlKemVector("mlkem1024.json", MLKEMParameters.ml_kem_1024, publicKeyLength = 1_568)
    }

    @Test
    fun bouncyCastleProviderMatchesXWingVectors() {
        val vectors = loadVector<XWingVectors>("x_wing.json")
        verifyBouncyCastleXWingVector(
            vectors.xWing_768,
            MLKEMParameters.ml_kem_768,
            mlKemPublicKeyLength = 1_184,
            mlKemCiphertextLength = 1_088,
        )
    }

    @Test
    fun manifestDeclaresKotlinBouncyCastleExecutableCoverage() {
        val manifest = loadVector<Manifest>("manifest.json")
        val lane =
            manifest
                .runtimeLanes
                .first { it.name == "kotlin-native-jvm" }

        assertEquals("executable", lane.status)
        assertEquals(
            "cd crates/conformance/platform/kotlin && ./gradlew test --rerun-tasks",
            lane.harness,
        )
        assertEquals(
            listOf(
                "P-256",
                "P-384",
                "P-521",
                "Ed25519",
                "secp256k1",
                "BIP-340-Schnorr",
                "RSA",
                "X25519",
                "ML-DSA-44",
                "ML-DSA-65",
                "ML-DSA-87",
                "SLH-DSA-SHA2-128s",
                "ML-KEM-512",
                "ML-KEM-768",
                "ML-KEM-1024",
                "X-Wing-768",
                "HPKE-P256-SHA256-AES256GCM",
                "HPKE-X25519-SHA256-CHACHA20POLY1305",
                "AES-128-GCM",
                "AES-192-GCM",
                "AES-256-GCM",
                "AES-128-KW",
                "AES-192-KW",
                "AES-256-KW",
                "ChaCha20-Poly1305",
                "HMAC-SHA-256",
                "HMAC-SHA-384",
                "HMAC-SHA-512",
                "HKDF-SHA256",
                "HKDF-SHA384",
                "HKDF-SHA512",
                "JWA-CONCAT-KDF-SHA256",
                "KMAC256",
                "PBKDF2-HMAC-SHA-256",
                "PBKDF2-HMAC-SHA-512",
                "SHA2-256",
                "SHA2-384",
                "SHA2-512",
                "SHA3-224",
                "SHA3-256",
                "SHA3-384",
                "SHA3-512",
                "JWK",
                "JWK-Multikey",
            ),
            lane.algorithms,
        )
        val notes = lane.notes.joinToString(separator = "\n")
        assertContains(notes, "Bouncy Castle bcprov-jdk18on 1.86")
        assertContains(notes, "--rerun-tasks")
    }
}
