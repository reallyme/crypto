// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { identityEncodings } from "./generate_identity_encodings.mjs";
import { sdkDescriptor } from "./generate_jwk_profiles.mjs";

const descriptor = sdkDescriptor();

test("identity conversions require their exact wire operations", () => {
  for (const name of ["ASSERT", "ENCODE", "DECODE", "BIP340_ENCODE", "BIP340_DECODE"]) {
    const changed = structuredClone(descriptor);
    const type = changed.file.flatMap(file => file.enumType ?? []).find(item => item.name === "PublicKeyFormatOperation");
    const member = type.value.find(entry => entry.name === "PUBLIC_KEY_FORMAT_OPERATION_" + name);
    member.name += "_UNREVIEWED";
    assert.throws(() => identityEncodings(changed, descriptor, "secp256k1"), /public key|BIP-340/u);
  }
});

test("wire identities reject drift in each provider width", () => {
  for (const [provider, width] of [
    ["ed25519", "PUBLIC_KEY_LENGTH"], ["x25519", "X25519_PUBLIC_KEY_LEN"],
    ["secp256k1", "SECP256K1_PUBLIC_KEY_COMPRESSED_LEN"], ["secp256k1", "BIP340_SCHNORR_PUBLIC_KEY_LEN"],
  ]) {
    const changed = structuredClone(descriptor);
    const modules = changed.file.flatMap(file => file.options?.["[reallyme.crypto.contract.v1.constant_registry]"]?.modules ?? []);
    const module = modules.find(item => item.nativeModule === provider);
    module.constants.find(item => item.nativeName === width).unsignedValue = "31";
    assert.throws(() => identityEncodings(descriptor, changed, provider), /inconsistent public key width/u);
  }
});
