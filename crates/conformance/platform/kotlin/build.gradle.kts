// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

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
}

apply(from = file("../../../../gradle/ktlint-dependencies.gradle.kts"))

ktlint {
    version.set("2.0.0")
}

group = "me.really"
version = "0.6.0"

dependencyLocking {
    lockAllConfigurations()
}

kotlin {
    sourceSets {
        test {
            kotlin.srcDir("../../../../contracts/vectors/src/testFixtures/kotlin")
        }
    }
    jvmToolchain(21)
    compilerOptions {
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    testImplementation(kotlin("test"))
    // Only test fixtures use serialization. Keep the compiler plugin off the main classpath.
    add(
        "kotlinCompilerPluginClasspathTest",
        "org.jetbrains.kotlin:kotlin-serialization-compiler-plugin-embeddable:2.5.0",
    )
    testImplementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
    testImplementation("org.junit.jupiter:junit-jupiter-api:6.1.3")
    testImplementation("org.bouncycastle:bcprov-jdk18on:1.87")
    testImplementation("fr.acinq.secp256k1:secp256k1-kmp-jvm:0.25.0")
    testImplementation("fr.acinq.secp256k1:secp256k1-kmp-jni-jvm:0.25.0")
    testRuntimeOnly("org.junit.jupiter:junit-jupiter-engine:6.1.3")
}

tasks.test {
    useJUnitPlatform()
    systemProperty(
        "reallyme.crypto.vectors.dir",
        providers
            .environmentVariable("REALLYME_CRYPTO_VECTORS_DIR")
            .orElse(
                layout.projectDirectory
                    .dir("../../../../vectors")
                    .asFile.absolutePath,
            ).get(),
    )
}
