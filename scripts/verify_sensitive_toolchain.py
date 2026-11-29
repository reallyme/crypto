# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Bind standard-library ownership facts to the shipped Rust 1.100 archives."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import subprocess

from sensitive_stack_error import require

# Official target archives are independent of the host compiler architecture.
# Ownership summaries must be reviewed again when these inputs change.
ARCHIVES = {
    "aarch64-apple-darwin": {
        "std": "85ac9bafa080a400d725d7fe491de9d60c12f4270ff2e11d5f619fe8247c58a3",
        "alloc": "88b4fe8ee6f050ecd5cdc5b372ecdca4c8f8ac628ae534e8b1c83d9c75efe12c",
        "core": "d951514ea78a03aca3bb1aebe77337bb8a537822463185c74132b5bf0976a4cf"
    },
    "x86_64-apple-darwin": {
        "std": "33e1c6b8ca0d6982910fe518a55fb3fdbae8773cf0ecc02f2a0da5d55ea429db",
        "alloc": "9d025e45a26119f3f2f49954bcbf6cbe6e8ea97e7af494918ac4624be911ff5f",
        "core": "b66a5b3dcee1d85738cb6eddca86d3d811a92ebe86b23c45ee6639f0e8d1567e"
    },
    "aarch64-apple-ios": {
        "std": "b8e860d42ac467da63cc2dc9538205e6d3ece70cb665d482dd06aa189d70465a",
        "alloc": "2d05e6ad25a895bbf9d013510c26a6df9a4bddf65740b1f880ab6b6d0da04d5c",
        "core": "b079ccff641dd96885965fc68af9542363a211808c7eb6fad705cf7ec6d7b2c8"
    },
    "aarch64-apple-ios-sim": {
        "std": "aaaa85dadf10b8b213bf752a5ea7aca6a57c7e3a7851d1b72a0d73d3dde4ff99",
        "alloc": "acb2299169276ee40971bbb692359a5f8c12e12c5e7acc6028f79cd25c73d642",
        "core": "0feba59999f9a7df10ed83d2ded8ebfaf55e0e89b6020833064ee372a3328522"
    },
    "x86_64-apple-ios": {
        "std": "7309f9f2770e0ad552248a1502387ea744771be70c4f5ff090b42475bbc776e9",
        "alloc": "4fffb59486422466bad2b33d3cc170dc80b524b2960986d455328f673c8bebca",
        "core": "9b9329cac7a4d2ad5645a6d8f23063940cad15b9842ffcb511dcf09fab71715a"
    },
    "aarch64-linux-android": {
        "std": "6859274834401c7d2e2c866a2deeb60bfd9c48d78175b4909f3f811d27b4eb91",
        "alloc": "b454bc6eea7bad1ffd2e47af7073fd9bc385e7ebd5694f52e8202690d09061da",
        "core": "e721fbc9726db2b42e17da2dd53c56e692109ebc621f5ac1c93116c759568143"
    },
    "armv7-linux-androideabi": {
        "std": "404875f7366abec066c923853efa4c2d4bc0edd71ec39f71d5d1eb37421fc1c7",
        "alloc": "59df27e6652e6785dbd2e60917602fc0d952bb4a2ef3f18f32ebeb2c1a80069c",
        "core": "55abafea12d00a83a52dffea752ad6c5f67c11500906bfadb8723307f70e513b"
    },
    "i686-linux-android": {
        "std": "9be0151b4426ececaf396318d3479c9464e9ce8f0162b180593f3594375d37e0",
        "alloc": "ee61ce910cc616c6fdaa2c0d7d5fe37678a979c6f5e081c04e8d42c2461eaf98",
        "core": "7152276f6e6b42a63f39dc244a7a3cf5ce1480a4d2b1a6e233331b33b80df6c2"
    },
    "x86_64-linux-android": {
        "std": "f37723f29d44f764988a238dd5961becb62467f7b6bc1b95958b05ebfbbdb9b3",
        "alloc": "5177b65ae0a56ef6cd0e4ecd792e348701d6862ccce2c3bb4fa2020b93ffdd56",
        "core": "bbac34324ca046f2b7043a56e25d8dceedddc6987fe907e292787e533de32afc"
    },
    "x86_64-unknown-linux-gnu": {
        "std": "d130c7da8454c20e50f20f65ade46fe1ab8a4b468b61f9a689631ca056270c34",
        "alloc": "6eccce102d686b202754f0d745652e3f77ca89552611ee19f326d8aeee62c574",
        "core": "fe62a285cc2ca374c0e82a7afecda21ee81705d2019e84f8d70e740213bfac46"
    },
    "aarch64-unknown-linux-gnu": {
        "std": "c9d06f30bf0c25aa61dad75d9c42a1955c46524daef854793a1e22f435c65f45",
        "alloc": "bf072c230eb4462674666936f6e92cc0940e24773b800c8ed97f6ac348e6a87c",
        "core": "68d00f0b47403640122190b616ea703fbaddf5e9aeba84fb6146376a549c9bee"
    },
    "x86_64-pc-windows-msvc": {
        "std": "81660fa46d528f3f9f69feab602da47fc915dd1a0962ecef53103b1845145b83",
        "alloc": "8bc6328b954b3e06a27c2b5898e45732bd1e83e2a59bf884bc54d61ce5976f56",
        "core": "0b4b82b7e73f25ec34be3d4530dec629fe59382ff482e477bd36f73bea0c9c52"
    },
    "wasm32-unknown-unknown": {
        "std": "77445bc767d4cd6c879aeeeaae3d50bceb31f1525590bb39b531f04ebc90b9af",
        "alloc": "f7ab1ce49c2f853c277f5844c882adcca6469d3711635bce407a1d0afc8eca63",
        "core": "7c2569293f728bffda1f68f2c4bab7c8fa49c238923138173a6827c4676f00d7"
    }
}


@dataclass(frozen=True)
class ReviewedToolchain:
    target: str
    libraries: frozenset[str]


def reviewed_toolchain(compiler: str, target: str) -> ReviewedToolchain:
    version = subprocess.check_output([compiler, '-vV'], text=True)
    require('release: 1.100.0\n' in version
            and 'commit-hash: 0ef1bc386059596dada8fb65b50425aab2ea637a\n' in version
            and 'LLVM version: 23.1.5\n' in version, 'STACK_RUNTIME_TOOLCHAIN_UNREVIEWED')
    require(target in ARCHIVES, 'STACK_RUNTIME_TARGET_UNREVIEWED')
    root = Path(subprocess.check_output([compiler, '--print', 'sysroot'], text=True).strip())
    for name, digest in ARCHIVES[target].items():
        files = list((root / 'lib/rustlib' / target / 'lib').glob(f'lib{name}-*.rlib'))
        require(len(files) == 1 and files[0].is_file() and not files[0].is_symlink(),
                'STACK_RUNTIME_ARCHIVE_MISSING')
        with files[0].open('rb') as stream:
            require(hashlib.file_digest(stream, 'sha256').hexdigest() == digest,
                    'STACK_RUNTIME_ARCHIVE_CHANGED')
    return ReviewedToolchain(target, frozenset(ARCHIVES[target]))
