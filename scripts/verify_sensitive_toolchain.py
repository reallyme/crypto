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
        "std": "de6f2b5b32aeb853e1fd09018925833b23100395a9e23201e917ca1cfbc577ce",
        "alloc": "80a5273166bd71fb17e20c612951fd15df741d2bebe450a4b6e6bb6eca8966de",
        "core": "7ba71619ea77fa5a4a342e06b8cc0539af1b5be9a9e2504e717847449ece7a92"
    },
    "x86_64-apple-darwin": {
        "std": "12ad063c4fcfa18a0657d38536f6ca2ac1a3015515d1a80727f093c3af34d1d3",
        "alloc": "f3822f7a3fb4405bd562eb52414162adbe3caaadfbb40c19019a2b2741f5311d",
        "core": "d4e364210b4db242bec62599e9586fc6940fa9b1e0952e8cdb63e23e934c6672"
    },
    "aarch64-apple-ios": {
        "std": "14e07956b0280ef1d1acf43c8014d706b23be6e9f19fe6855d6ce7a66c50c64b",
        "alloc": "d8e5398f5742f63c87df150e2076de1e6f5d3c56c65c8a4c3398de1488c203c7",
        "core": "97433449cef30a99cedcc77053c6112e7e3331aa5f8145b6dc47882889e2aef4"
    },
    "aarch64-apple-ios-sim": {
        "std": "4fe53ffce492b18f5b36becbdd5aa3ee250b706da7faae95efd89f689e3b30a9",
        "alloc": "e3f756d8964048a39deb47d757e3a8b122898063e0c3af1a89fe189f3cba3e8a",
        "core": "a5f31327d9911665e04b97c2a3fe7ce11aeff17f431bd80ec44d0c0990a2f1ae"
    },
    "x86_64-apple-ios": {
        "std": "e75a504eed7b261ab8491c16cf8b17472488ab42a923e6a8005267298c2ce90c",
        "alloc": "daac3deba9503f7608db62cf344dc34c0830aae9faafd1ae5b3100e0f3d0747b",
        "core": "cd3e244b2b3ef2b5f5ea77f1ebefa5bdf721d7f8b489aad6932e450ae5eb214b"
    },
    "aarch64-linux-android": {
        "std": "4dbd91bcd3fd0f168609c0ac4f2cb97cb795c6f5f8158f111e0ae657de9a6085",
        "alloc": "e04935e62795d6cad9643c650f5c3e10dd57c7f49587a91ca3b6596bf9275e6d",
        "core": "91fda0396376c2d24b7e7abe20cfe55eb14e3a8c8fe39e2d6c4827371aa4a919"
    },
    "armv7-linux-androideabi": {
        "std": "88508ad3d279997461e3e7f130365e86bb11c8327977f6ed7fa85dc398170099",
        "alloc": "e95238e83603cf44d10d67d7b497d5491d04d45d25c1545a47d18d9bae2deb27",
        "core": "aea4a3d488bde79d8608b6da7bd6228954b08ba2787eba09ee01dc16a49e90ca"
    },
    "i686-linux-android": {
        "std": "eac1a8e56da6ba21ef46c4b1ec739c538951df38f4c20e481eeb9dd62a03b728",
        "alloc": "4ce98d333f6917506e28746c836800eaafa16b309141caecff33f376ddd1661b",
        "core": "6089ee5eec365fab69fb4be6c6093b0c76d06f4d3de16d4878b7116df76a58be"
    },
    "x86_64-linux-android": {
        "std": "8fad137e9ce44e64819e10a7372de9013e7e539a3f25a97b344fa1ca29286909",
        "alloc": "4c864802b2739efd25dbb0af163cff3c1cc966224d3ae36508983503819077ac",
        "core": "58055edaba753c8372e1a872684ff6caf6ba6013a2c4221bca4d160d49094258"
    },
    "x86_64-unknown-linux-gnu": {
        "std": "e7ce4fda3165b9bf611dd0660bfdee235045c5aa9b257617e7077a8a2b9ea709",
        "alloc": "d759d7422fa1554fab209f020d042b277762e2169ed529223b5145040ded4af4",
        "core": "923e613cc41ae167ce2f41edc4716611794432f9dbc4b3e87098379cdf11a2a2"
    },
    "aarch64-unknown-linux-gnu": {
        "std": "d1dc68d33d26a3533e019b591a39661b6095db30c5ef30b9aef3d3330b783a10",
        "alloc": "e87a88177d6a448df8c3ef434f066b31435251e0695684995a7c318857372f02",
        "core": "829ad3cbc19618592d001fdbd8c0d75e4a2168f00ee5c79d0435f54527b89806"
    },
    "x86_64-pc-windows-msvc": {
        "std": "508ce284672c8c3836f5376f0c6957abefe0c3fe454503dde1c7daae2d2253e5",
        "alloc": "e686b2b3e2e18b945d2c0a5c13c4c72108d0b3cc303a84dfa74f9d63b7e8fed1",
        "core": "af9785251ded335cd8d8857fcb98c6046afdcf22fc65249bfadcf7aec8fc2d28"
    },
    "wasm32-unknown-unknown": {
        "std": "b728f9f39fb6d57399f1668f18641a6fbf81c084febaf27e7924b45105c94dd5",
        "alloc": "99e26bf5f0aa615eb9feb53c2444ca60ea443084604f8c3f657051e16a3c1917",
        "core": "f0a0865fdee7a29539fc7d2284d1656a98a3c3f1edd992a7177a30bf5f2d6c5d"
    }
}


@dataclass(frozen=True)
class ReviewedToolchain:
    target: str
    libraries: frozenset[str]


def reviewed_toolchain(compiler: str, target: str) -> ReviewedToolchain:
    version = subprocess.check_output([compiler, '-vV'], text=True)
    require('release: 1.100.1\n' in version
            and 'commit-hash: 20ddd01716a87c0fcf06ae4752d85a4abc15bcdf\n' in version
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
