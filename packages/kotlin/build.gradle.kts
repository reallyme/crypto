// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import org.gradle.api.publish.maven.tasks.PublishToMavenLocal
import org.gradle.api.publish.maven.tasks.PublishToMavenRepository
import org.gradle.external.javadoc.StandardJavadocDocletOptions
import org.gradle.jvm.tasks.Jar
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest

buildscript {
    configurations.classpath {
        resolutionStrategy.activateDependencyLocking()
        // Plugin classpaths resolve before application dependency constraints.
        resolutionStrategy.force(
            "com.google.code.gson:gson:2.15.0",
            "com.google.errorprone:error_prone_annotations:2.54.0",
            "org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm:1.11.0",
        )
    }
}

plugins {
    id("org.jlleitschuh.gradle.ktlint") version "15.0.1"
    kotlin("jvm") version "2.5.0"
    `java-library`
    `maven-publish`
    signing
}

apply(from = file("../../gradle/ktlint-dependencies.gradle.kts"))

ktlint {
    version.set("2.0.0")
    kotlinScriptAdditionalPaths {
        include(fileTree("../../gradle") { include("ktlint-dependencies.gradle.kts") })
    }
    // The schema generation gate checks these bindings against the generator output.
    val generatedKotlin = file("../../gen/kotlin").normalize()
    filter {
        exclude {
            it.file
                .normalize()
                .toPath()
                .startsWith(generatedKotlin.toPath())
        }
    }
}

group = "me.really"
version = "0.6.0"

dependencyLocking {
    lockAllConfigurations()
}

// Kotlin resolves its signing provider separately from the SDK runtime.
// Keep that isolated provider patched without exporting tooling constraints.
configurations.configureEach {
    if (name == "kotlinBouncyCastleConfiguration") {
        for (component in listOf("bcpg-jdk18on", "bcpkix-jdk18on", "bcprov-jdk18on", "bcutil-jdk18on")) {
            project.dependencies.constraints
                .add(name, "org.bouncycastle:$component:1.87")
                .because("The compiler signing provider needs the current Bouncy Castle security fixes")
        }
    }
}

val remoteMavenRepositoryUrl =
    providers
        .gradleProperty("reallyme.maven.repositoryUrl")
        .orElse(providers.environmentVariable("REALLYME_MAVEN_REPOSITORY_URL"))
val remoteMavenUsername =
    providers
        .gradleProperty("reallyme.maven.username")
        .orElse(providers.environmentVariable("REALLYME_MAVEN_USERNAME"))
val remoteMavenPassword =
    providers
        .gradleProperty("reallyme.maven.password")
        .orElse(providers.environmentVariable("REALLYME_MAVEN_PASSWORD"))
val signingKey =
    providers
        .gradleProperty("signingInMemoryKey")
        .orElse(providers.environmentVariable("MAVEN_SIGNING_KEY"))
val signingPassword =
    providers
        .gradleProperty("signingInMemoryKeyPassword")
        .orElse(providers.environmentVariable("MAVEN_SIGNING_PASSWORD"))
val requireRemoteMavenPublishing =
    providers
        .gradleProperty("reallyme.maven.requireRemote")
        .map { it == "true" }
        .orElse(false)

fun nonBlank(value: String?): String? = value?.trim()?.takeIf { it.isNotEmpty() }

fun sha256Hex(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

val remoteMavenRepositoryUrlValue = nonBlank(remoteMavenRepositoryUrl.orNull)
val remoteMavenUsernameValue = nonBlank(remoteMavenUsername.orNull)
val remoteMavenPasswordValue = nonBlank(remoteMavenPassword.orNull)
val signingKeyValue = nonBlank(signingKey.orNull)
val signingPasswordValue = nonBlank(signingPassword.orNull)
val configuredNativeResourcesDir = providers.gradleProperty("reallyme.crypto.nativeResourcesDir")
val nativeResourcesDir =
    configuredNativeResourcesDir
        .map { file(it) }
        .orElse(layout.buildDirectory.dir("generated/native-resources-v1").map { it.asFile })
val requireFullNativeResources =
    providers
        .gradleProperty("reallyme.crypto.requireFullNativeResources")
        .map { it == "true" }
        .orElse(false)
val requiredNativeResources =
    listOf(
        "me/really/crypto/native/linux-x86_64/libcrypto_ffi.so",
        "me/really/crypto/native/linux-aarch64/libcrypto_ffi.so",
        "me/really/crypto/native/macos-x86_64/libcrypto_ffi.dylib",
        "me/really/crypto/native/macos-aarch64/libcrypto_ffi.dylib",
        "me/really/crypto/native/windows-x86_64/crypto_ffi.dll",
        "me/really/crypto/native/native-manifest.pb",
    )
val maxNativeResourceEntries = 64

fun nativeResourcePaths(root: File): Set<String> {
    if (!root.isDirectory || Files.isSymbolicLink(root.toPath())) {
        throw GradleException("ReallyMe crypto native resource root is not a regular directory")
    }
    val paths = mutableSetOf<String>()
    var entryCount = 0
    root.walkTopDown().forEach { entry ->
        if (entry == root) {
            return@forEach
        }
        entryCount += 1
        if (entryCount > maxNativeResourceEntries) {
            throw GradleException("ReallyMe crypto native resource tree contains too many entries")
        }
        if (Files.isSymbolicLink(entry.toPath())) {
            throw GradleException("ReallyMe crypto native resource tree contains a symbolic link")
        }
        if (entry.isFile) {
            paths.add(entry.relativeTo(root).invariantSeparatorsPath)
        } else if (!entry.isDirectory) {
            throw GradleException("ReallyMe crypto native resource tree contains an unsupported entry")
        }
    }
    return paths
}

fun verifyExactNativeResources(root: File, expectedPaths: Set<String>) {
    if (nativeResourcePaths(root) != expectedPaths) {
        throw GradleException("ReallyMe crypto native resources do not match the exact required file set")
    }
}

val hostNativePlatform =
    when {
        System.getProperty("os.name").contains("Mac", ignoreCase = true) -> "macos"
        System.getProperty("os.name").contains("Linux", ignoreCase = true) -> "linux"
        System.getProperty("os.name").contains("Windows", ignoreCase = true) -> "windows"
        else -> null
    }
val hostNativeArch =
    when (System.getProperty("os.arch").lowercase()) {
        "aarch64", "arm64" -> "aarch64"
        "amd64", "x86_64" -> "x86_64"
        else -> null
    }
val hostNativeLibraryName =
    when (hostNativePlatform) {
        "macos" -> "libcrypto_ffi.dylib"
        "windows" -> "crypto_ffi.dll"
        "linux" -> "libcrypto_ffi.so"
        else -> "unsupported-native-library"
    }
val hostNativeSupported = hostNativePlatform != null && hostNativeArch != null
val requiredHostNativeResource =
    if (hostNativeSupported) {
        "me/really/crypto/native/$hostNativePlatform-$hostNativeArch/$hostNativeLibraryName"
    } else {
        null
    }

kotlin {
    jvmToolchain(21)
    compilerOptions {
        allWarningsAsErrors.set(true)
        // Keep the published Kotlin language and API level across compiler updates.
        languageVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_4)
        apiVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_4)
    }
    sourceSets {
        main {
            kotlin.srcDir("../../gen/kotlin")
        }
        test {
            kotlin.srcDir("../../contracts/vectors/src/testFixtures/kotlin")
        }
    }
}

java {
    withSourcesJar()
    withJavadocJar()
}

sourceSets {
    named("main") {
        java.srcDir("../../gen/java")
        resources.srcDir(nativeResourcesDir)
    }
}

val buildHostNativeLibrary =
    tasks.register<Exec>("buildHostNativeLibrary") {
        group = "build"
        description = "Builds the host Rust JNI library for local JVM tests."
        onlyIf { !configuredNativeResourcesDir.isPresent && hostNativeSupported }
        workingDir = layout.projectDirectory.dir("../..").asFile
        // Match release packaging and prevent ambient codegen flags from silently
        // disabling the native panic firewall during JVM integration tests.
        environment("RUSTFLAGS", "")
        environment("CARGO_ENCODED_RUSTFLAGS", "")
        commandLine(
            "cargo",
            "build",
            "--locked",
            "-p",
            "crypto-ffi",
            // Match stageHostNativeResource even when the caller sets
            // CARGO_TARGET_DIR; otherwise tests can load a stale JNI library.
            "--target-dir",
            layout.projectDirectory
                .dir("../../target")
                .asFile.absolutePath,
            "--profile",
            "release-ffi",
        )
    }

val stageHostNativeResource =
    tasks.register<Copy>("stageHostNativeResource") {
        group = "build"
        description = "Stages the host Rust JNI library as a JVM package resource for local tests."
        onlyIf { !configuredNativeResourcesDir.isPresent && hostNativeSupported }
        dependsOn(buildHostNativeLibrary)
        from(layout.projectDirectory.file("../../target/release-ffi/$hostNativeLibraryName"))
        into(
            nativeResourcesDir.map {
                it.resolve("me/really/crypto/native/$hostNativePlatform-$hostNativeArch")
            },
        )
    }

fun checkedOutCommitSha(): String {
    val checkedOutSha =
        providers
            .exec {
                workingDir = layout.projectDirectory.dir("../..").asFile
                commandLine("git", "rev-parse", "HEAD")
            }.standardOutput.asText
            .get()
            .trim()
    val fullSha = Regex("^[0-9a-f]{40}$")
    if (!fullSha.matches(checkedOutSha)) {
        throw GradleException("checked-out git commit SHA is not a lowercase full SHA")
    }
    val githubSha = providers.environmentVariable("GITHUB_SHA").orNull
    if (githubSha != null) {
        if (!fullSha.matches(githubSha)) {
            throw GradleException("GITHUB_SHA is not a lowercase full SHA")
        }
        if (githubSha != checkedOutSha) {
            throw GradleException("GITHUB_SHA does not match the checked-out source SHA")
        }
    }
    return checkedOutSha
}

val writeHostNativeManifest =
    tasks.register("writeHostNativeManifest") {
        group = "build"
        description = "Writes the host native checksum manifest for local JVM tests."
        onlyIf { !configuredNativeResourcesDir.isPresent && hostNativeSupported }
        dependsOn(stageHostNativeResource)
        val manifestFile =
            nativeResourcesDir.map {
                it.resolve("me/really/crypto/native/native-manifest.pb")
            }
        val stagedLibraryFile =
            nativeResourcesDir.map {
                it.resolve("me/really/crypto/native/$hostNativePlatform-$hostNativeArch/$hostNativeLibraryName")
            }
        inputs.file(stagedLibraryFile)
        inputs.property("sourceCommit", providers.provider { checkedOutCommitSha() })
        inputs.files(
            "../../scripts/write_native_manifest.mjs",
            "../../scripts/read_bounded_file.mjs",
            "../../scripts/native_manifest.mjs",
            "../../contracts/native/gen/reallyme/crypto/packaging/v1/native_resources_pb.js",
            "../../contracts/native/package-lock.json",
        )
        outputs.file(manifestFile)
        doLast {
            if (!hostNativeSupported) {
                throw GradleException("unsupported host platform for ReallyMe crypto JNI resources")
            }
            val library = stagedLibraryFile.get()
            val bytes = library.readBytes()
            val relativePath = "$hostNativePlatform-$hostNativeArch/$hostNativeLibraryName"
            val manifest =
                providers
                    .exec {
                        workingDir = layout.projectDirectory.dir("../..").asFile
                        commandLine(
                            "node",
                            "scripts/write_native_manifest.mjs",
                            "--from-digests",
                            checkedOutCommitSha(),
                            relativePath,
                            sha256Hex(bytes),
                            bytes.size.toString(),
                        )
                    }.standardOutput.asBytes
                    .get()
            manifestFile.get().writeBytes(manifest)
        }
    }

dependencies {
    // Keep the published runtime aligned with the supported Kotlin 2.4 line.
    api("org.jetbrains.kotlin:kotlin-stdlib") {
        version { strictly("[2.4.21,3.0.0)") }
    }
    implementation("com.google.code.gson:gson") {
        version { strictly("[2.15.0,3.0.0)") }
    }
    api("com.google.protobuf:protobuf-javalite") {
        version { strictly("[4.37.0,5.0.0)") }
    }
    api("com.google.protobuf:protobuf-kotlin-lite") {
        version { strictly("[4.37.0,5.0.0)") }
    }
    // Same pinned BouncyCastle the Kotlin conformance lane proves vectors
    // against; the SDK and the oracle must not drift apart.
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    // secp256k1 ECDSA and BIP-340 Schnorr are backed by Bitcoin Core
    // libsecp256k1 (the constant-time reference implementation) via ACINQ's
    // JNI bindings. This is the same C library the Swift lane uses through
    // CSecp256k1, so signatures are byte-identical across lanes and no EC
    // scalar math is hand-rolled. The `-jni-jvm` artifact bundles desktop
    // natives; an Android consumer swaps it for `secp256k1-kmp-jni-android`.
    implementation("fr.acinq.secp256k1:secp256k1-kmp-jvm") {
        version { strictly("[0.25.0,0.26.0)") }
    }
    implementation("fr.acinq.secp256k1:secp256k1-kmp-jni-jvm") {
        version { strictly("[0.25.0,0.26.0)") }
    }
    implementation("me.really:codec") {
        version { strictly("[0.5.1,0.6.0)") }
    }

    testImplementation("org.junit.jupiter:junit-jupiter-api:6.1.3")
    testImplementation(kotlin("test"))
    // Only test fixtures use serialization. Keep the compiler plugin off the main classpath.
    add(
        "kotlinCompilerPluginClasspathTest",
        "org.jetbrains.kotlin:kotlin-serialization-compiler-plugin-embeddable:2.5.0",
    )
    testImplementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
    testRuntimeOnly("org.junit.jupiter:junit-jupiter-engine:6.1.3")
}

// Deterministic KATs use a separate JNI image and JVM. Production resources
// remain release-ffi builds without the conformance-only native exports.
// A separate target directory also prevents this build from replacing an
// explicitly configured production debug library used by another test worker.
val protocolConformanceTarget = layout.projectDirectory.dir("../../target/kotlin-protocol-conformance")
val protocolConformanceLibrary = protocolConformanceTarget.file("debug/$hostNativeLibraryName")
val buildProtocolConformanceLibrary =
    tasks.register<Exec>("buildProtocolConformanceLibrary") {
        group = "verification"
        description = "Builds a test-only Rust JNI image for protocol known-answer tests."
        workingDir = layout.projectDirectory.dir("../..").asFile
        environment("RUSTFLAGS", "")
        environment("CARGO_ENCODED_RUSTFLAGS", "")
        environment("CARGO_BUILD_JOBS", "2")
        environment("CARGO_INCREMENTAL", "0")
        environment("CARGO_PROFILE_DEV_DEBUG", "0")
        commandLine(
            "cargo",
            "build",
            "--locked",
            "-p",
            "crypto-ffi",
            "--features",
            "test-vectors",
            "--target-dir",
            protocolConformanceTarget.asFile.absolutePath,
        )
    }
val postQuantumProviderTests = "**/ReallyMeCryptoPostQuantumTest.class"
val testRustProtocols =
    tasks.register<Test>("testRustProtocols") {
        description = "Checks Rust protocol and post-quantum known-answer vectors in an isolated JVM."
        group = "verification"
        dependsOn(buildProtocolConformanceLibrary)
        testClassesDirs =
            sourceSets.test
                .get()
                .output.classesDirs
        classpath = sourceSets.test.get().runtimeClasspath
        include(postQuantumProviderTests)
        environment("REALLYME_CRYPTO_FFI_LIBRARY_PATH", protocolConformanceLibrary.asFile.absolutePath)
        useJUnitPlatform()
    }

// JNI activation is process-wide. Run the unconfigured-provider contract in a
// separate test worker so another test cannot activate its provider first.
val unconfiguredProviderTests = "**/UnconfiguredRustProviderTest.class"
val testUnconfiguredRustProvider =
    tasks.register<Test>("testUnconfiguredRustProvider") {
        description = "Checks Rust-backed routes before native provider activation."
        group = "verification"
        testClassesDirs =
            sourceSets.test
                .get()
                .output.classesDirs
        classpath = sourceSets.test.get().runtimeClasspath
        include(unconfiguredProviderTests)
        useJUnitPlatform()
    }

tasks.test {
    dependsOn(tasks.jar)
    systemProperty(
        "reallyme.crypto.productionJar",
        tasks.jar
            .get()
            .archiveFile
            .get()
            .asFile.absolutePath,
    )
    dependsOn(testUnconfiguredRustProvider)
    dependsOn(testRustProtocols)
    exclude(postQuantumProviderTests)
    exclude(unconfiguredProviderTests)
    useJUnitPlatform()
    // The production worker verifies the same bundled image consumers load.
    // An ambient path may belong to another SDK or a conformance build.
    environment("REALLYME_CRYPTO_FFI_LIBRARY_PATH", "")
    val codecFfiLibraryPath = providers.environmentVariable("REALLYME_CODEC_FFI_LIBRARY_PATH")
    if (codecFfiLibraryPath.isPresent) {
        systemProperty("reallyme.codec.ffiLibraryPath", codecFfiLibraryPath.get())
    }
}

tasks.withType<Javadoc>().configureEach {
    val standardOptions = options as StandardJavadocDocletOptions
    standardOptions.addStringOption("Xdoclint:none", "-quiet")
}

tasks.named("processResources") {
    dependsOn(stageHostNativeResource)
    dependsOn(writeHostNativeManifest)
}

tasks.named<Jar>("sourcesJar") {
    // The runtime JAR intentionally carries native resources for JVM consumers,
    // but the source artifact must stay source-only for Maven Central hygiene.
    exclude("me/really/crypto/native/**")
}

val verifyBundledNativeResources =
    tasks.register("verifyBundledNativeResources") {
        group = "verification"
        description = "Verifies that release JVM artifacts include every supported native FFI library."
        dependsOn(stageHostNativeResource)
        dependsOn(writeHostNativeManifest)
        inputs.dir(nativeResourcesDir)
        doLast {
            if (!hostNativeSupported && !configuredNativeResourcesDir.isPresent) {
                throw GradleException("unsupported host platform for ReallyMe crypto JNI resources")
            }
            val root = nativeResourcesDir.get()
            verifyExactNativeResources(root, requiredNativeResources.toSet())
        }
    }

val verifyHostBundledNativeResource =
    tasks.register("verifyHostBundledNativeResource") {
        group = "verification"
        description = "Verifies that local JVM artifacts include the host Rust JNI library."
        dependsOn(stageHostNativeResource)
        dependsOn(writeHostNativeManifest)
        inputs.dir(nativeResourcesDir)
        doLast {
            val hostResource =
                requiredHostNativeResource
                    ?: throw GradleException("unsupported host platform for ReallyMe crypto JNI resources")
            val root = nativeResourcesDir.get()
            val expectedResources =
                if (requireFullNativeResources.get()) {
                    requiredNativeResources.toSet()
                } else {
                    setOf(hostResource, "me/really/crypto/native/native-manifest.pb")
                }
            verifyExactNativeResources(
                root,
                expectedResources,
            )
        }
    }

tasks.withType<PublishToMavenLocal>().configureEach {
    dependsOn(verifyHostBundledNativeResource)
    if (requireFullNativeResources.get()) {
        dependsOn(verifyBundledNativeResources)
    }
}

tasks.withType<PublishToMavenRepository>().configureEach {
    dependsOn(verifyBundledNativeResources)
}

val verifyRemoteMavenPublishingConfigured =
    tasks.register("verifyRemoteMavenPublishingConfigured") {
        group = "verification"
        description = "Verifies that every requested remote Maven publication is authenticated and signed."
        // A configured remote URL is itself authorization to create remote publish
        // tasks. Never let omission of the CI-only requireRemote flag bypass the
        // signing and credential gate for those tasks.
        onlyIf { requireRemoteMavenPublishing.get() || remoteMavenRepositoryUrlValue != null }
        doLast {
            val missing =
                buildList {
                    if (remoteMavenRepositoryUrlValue == null) {
                        add("REALLYME_MAVEN_REPOSITORY_URL or -Preallyme.maven.repositoryUrl")
                    }
                    if (remoteMavenUsernameValue == null) {
                        add("REALLYME_MAVEN_USERNAME or -Preallyme.maven.username")
                    }
                    if (remoteMavenPasswordValue == null) {
                        add("REALLYME_MAVEN_PASSWORD or -Preallyme.maven.password")
                    }
                    if (signingKeyValue == null) {
                        add("MAVEN_SIGNING_KEY or -PsigningInMemoryKey")
                    }
                    if (signingPasswordValue == null) {
                        add("MAVEN_SIGNING_PASSWORD or -PsigningInMemoryKeyPassword")
                    }
                }
            if (missing.isNotEmpty()) {
                throw GradleException(
                    "remote Maven publishing is not configured; missing non-empty ${missing.joinToString(", ")}",
                )
            }
        }
    }

tasks.named("publish") {
    dependsOn(verifyRemoteMavenPublishingConfigured)
}

tasks.withType<PublishToMavenRepository>().configureEach {
    dependsOn(verifyRemoteMavenPublishingConfigured)
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            artifactId = "crypto"
            from(components["java"])
            pom {
                name.set("ReallyMe Crypto")
                description.set(
                    "Cross-platform cryptography facade for Kotlin, JVM, and Android.",
                )
                url.set("https://github.com/reallyme/crypto")
                licenses {
                    license {
                        name.set("MIT License")
                        url.set("https://opensource.org/license/mit")
                        distribution.set("repo")
                    }
                    license {
                        name.set("Apache License, Version 2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                        distribution.set("repo")
                    }
                }
                developers {
                    developer {
                        id.set("reallyme")
                        name.set("ReallyMe Technologies Limited")
                        organization.set("ReallyMe Technologies Limited")
                        organizationUrl.set("https://github.com/reallyme")
                    }
                }
                scm {
                    connection.set("scm:git:https://github.com/reallyme/crypto.git")
                    developerConnection.set("scm:git:ssh://git@github.com/reallyme/crypto.git")
                    url.set("https://github.com/reallyme/crypto")
                }
            }
        }
    }
    repositories {
        maven {
            name = "localRelease"
            url =
                layout.buildDirectory
                    .dir("repos/releases")
                    .get()
                    .asFile
                    .toURI()
        }
        if (remoteMavenRepositoryUrlValue != null) {
            maven {
                name = "remoteRelease"
                url = uri(remoteMavenRepositoryUrlValue)
                credentials {
                    username = remoteMavenUsernameValue
                    password = remoteMavenPasswordValue
                }
            }
        }
    }
}

signing {
    if (signingKeyValue != null) {
        useInMemoryPgpKeys(signingKeyValue, signingPasswordValue)
        sign(publishing.publications["maven"])
    }
}
