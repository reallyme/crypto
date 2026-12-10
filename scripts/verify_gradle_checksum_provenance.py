#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Corroborate Gradle verification hashes against publisher repository bytes."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import argparse
import hashlib
import re
import subprocess
import tempfile
from pathlib import Path
import xml.etree.ElementTree as ET


FILES = (
    "packages/kotlin/gradle/verification-metadata.xml",
    "packages/kotlin-android/gradle/verification-metadata.xml",
    "crates/conformance/platform/kotlin/gradle/verification-metadata.xml",
)
REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
NAMESPACE = {"g": "https://schema.gradle.org/dependency-verification"}
REPOSITORIES = (
    "https://repo.maven.apache.org/maven2/",
    "https://dl.google.com/dl/android/maven2/",
    "https://plugins.gradle.org/m2/",
)
ARTIFACT_DOWNLOAD_TIMEOUT_SECONDS = 600
ARTIFACT_DOWNLOAD_ATTEMPTS = 3
PUBLISHER_DOWNLOAD_WORKERS = 4
CURL_TRANSIENT_RETRY_OPTIONS = ("--retry", "4", "--retry-max-time", "60")
COORDINATE_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._+-]*\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


# Gradle records variant names and packaging types that can differ from the Maven filename.
PUBLISHED_ARTIFACT_NAMES = {
    ("com.github.ajalt.clikt", "clikt-core-jvm", "5.2.1", "clikt-jvm-5.2.1.jar"):
        "clikt-core-jvm-5.2.1.jar",
    ("com.github.ajalt.clikt", "clikt-jvm", "5.2.1", "clikt-mordant-jvm-5.2.1.jar"):
        "clikt-jvm-5.2.1.jar",
    ("com.github.ajalt.colormath", "colormath-jvm", "3.7.0", "colormath-jvm.jar"):
        "colormath-jvm-3.7.0.jar",
    ("com.github.ajalt.mordant", "mordant-core-jvm", "3.1.1", "mordant-jvm-3.1.1.jar"):
        "mordant-core-jvm-3.1.1.jar",
    ("com.github.ajalt.mordant", "mordant-jvm", "3.1.1", "mordant-omnibus-jvm-3.1.1.jar"):
        "mordant-jvm-3.1.1.jar",
    ("one.util", "streamex", "0.7.2", "streamex-0.7.2.multi-release-jar"):
        "streamex-0.7.2.jar",
}


def validated_coordinate_part(value):
    if value is None or ".." in value or COORDINATE_PART.fullmatch(value) is None:
        raise ValueError("invalid Gradle verification coordinate")
    return value


def entries():
    """Read all declared artifact hashes, rejecting missing or conflicting entries."""
    result = {}
    for filename in FILES:
        root = ET.parse(REPOSITORY_ROOT / filename).getroot()
        for component in root.findall("g:components/g:component", NAMESPACE):
            group, name, version = (
                validated_coordinate_part(component.get(key))
                for key in ("group", "name", "version")
            )
            for artifact in component.findall("g:artifact", NAMESPACE):
                digest = artifact.find("g:sha256", NAMESPACE)
                if digest is None:
                    raise ValueError("artifact lacks a SHA-256 verification hash")
                key = (group, name, version, validated_coordinate_part(artifact.get("name")))
                value = digest.get("value")
                if value is None or SHA256.fullmatch(value.lower()) is None:
                    raise ValueError("invalid Gradle verification SHA-256 hash")
                expected = value.lower()
                if key in result and result[key] != expected:
                    raise ValueError(f"conflicting metadata: {key}")
                result[key] = expected
    if not result:
        raise ValueError("Gradle verification metadata has no artifact hashes")
    return result


def verify(item):
    """Return the publisher evidence for one locally pinned artifact hash."""
    (group, name, version, artifact), expected = item
    published_name = PUBLISHED_ARTIFACT_NAMES.get((group, name, version, artifact), artifact)
    path = f"{group.replace('.', '/')}/{name}/{version}/{published_name}.sha256"
    if group.startswith(("androidx.", "com.android.", "com.google.android.")):
        preferred = (REPOSITORIES[1], REPOSITORIES[0], REPOSITORIES[2])
    elif name.endswith(".gradle.plugin"):
        preferred = (REPOSITORIES[2], REPOSITORIES[0], REPOSITORIES[1])
    else:
        preferred = REPOSITORIES
    # Resolve one repository completely before considering the next. Plugin
    # marker POMs can differ byte-for-byte between the plugin portal and Maven
    # Central, so a later mirror's sidecar must not override the first source's
    # matching artifact when that source omits SHA-256 sidecars.
    with tempfile.TemporaryDirectory(prefix="crypto-gradle-check-") as directory:
        destination = Path(directory) / "artifact"
        failures = []
        for base in preferred:
            destination.unlink(missing_ok=True)
            sidecar = subprocess.run(
                (
                    "curl", "-fLsS", "--proto", "=https", "--proto-redir", "=https",
                    *CURL_TRANSIENT_RETRY_OPTIONS,
                    "--max-time", "8", "--max-filesize", "1024", base + path,
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            if sidecar.returncode == 0:
                words = sidecar.stdout.strip().split()
                published = words[0].lower() if words else ""
                if published == expected:
                    return ("match-sha256", base, (group, name, version, artifact))
                return ("mismatch", base, (group, name, version, artifact, expected, published))

            # A fresh publisher download corroborates exact bytes when a
            # SHA-256 sidecar is unavailable. SHA-1 is never sufficient.
            for _ in range(ARTIFACT_DOWNLOAD_ATTEMPTS):
                completed = subprocess.run(
                    (
                        "curl", "-fLsS", "--proto", "=https", "--proto-redir", "=https",
                        *CURL_TRANSIENT_RETRY_OPTIONS,
                        "--max-time", str(ARTIFACT_DOWNLOAD_TIMEOUT_SECONDS),
                        "--max-filesize", "134217728",
                        "-C", "-", "-o", str(destination), "--write-out", "%{http_code}",
                        base + path[:-7],
                    ),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if completed.returncode != 28:
                    break
                # Curl preserves the authenticated HTTPS bytes already
                # received. Resume only timeouts, then hash the complete file
                # so a changed publisher response cannot pass verification.
            if completed.returncode != 0:
                http_status = completed.stdout.strip()
                if re.fullmatch(r"[0-9]{3}", http_status) is None:
                    http_status = "unknown"
                failures.append((base, completed.returncode, http_status))
                continue
            with destination.open("rb") as stream:
                published_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
            if published_sha256 == expected:
                return ("match-artifact-sha256", base, (group, name, version, artifact))
            return ("mismatch", base, (group, name, version, artifact, expected, published_sha256))

    return ("unavailable", "", (group, name, version, artifact, tuple(failures)))


def tooling_records(artifacts):
    """Include every trusted executable dependency, including plugin classpaths."""
    coordinates = {
        ":".join((group, name, version))
        for group, name, version, artifact in artifacts
        if artifact.endswith((".jar", ".aar", ".multi-release-jar"))
        and not artifact.endswith(("-sources.jar", "-javadoc.jar"))
    }
    if not coordinates:
        raise ValueError("Gradle verification metadata has no executable dependencies")
    return "".join(f"{coordinate}=buildTooling\n" for coordinate in sorted(coordinates))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--osv-lockfile", type=Path, help="Write a temporary scan input instead of fetching publisher bytes")
    args = parser.parse_args()
    all_entries = entries()
    if args.osv_lockfile is not None:
        records = tooling_records(all_entries)
        args.osv_lockfile.parent.mkdir(parents=True, exist_ok=True)
        args.osv_lockfile.write_text(records)
        raise SystemExit(0)
    # Publisher services can rate-limit shared CI egress. Keep the request
    # fan-out small; curl retries transient HTTP failures without accepting
    # cached bytes or weakening the independent SHA-256 comparison.
    with ThreadPoolExecutor(max_workers=PUBLISHER_DOWNLOAD_WORKERS) as executor:
        results = list(executor.map(verify, all_entries.items()))
    counts = Counter(result[0] for result in results)
    sources = Counter(result[1] for result in results if result[0].startswith("match"))
    print(f"unique entries: {len(all_entries)}; results: {dict(counts)}")
    print(f"matched repositories: {dict(sources)}")
    for status in ("mismatch", "unavailable"):
        values = [result[2] for result in results if result[0] == status]
        print(status, values[:30])
    if counts["mismatch"] or counts["unavailable"]:
        raise SystemExit(1)
