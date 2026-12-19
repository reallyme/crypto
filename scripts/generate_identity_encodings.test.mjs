// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { bip340Operations, bip340Provider } from "./generate_bip340_bindings.mjs";
import { bufferProjections } from "./generate_buffer_bindings.mjs";
import { parseContractConstantsDescriptor } from "./generate_contract_constants.mjs";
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

test("BIP-340 preserves native argument order and rejects changes to fixed widths", () => {
  const views = bufferProjections(descriptor);
  const native = bip340Operations(views);
  assert.deepEqual(views.bipInputs, ["message32", "secret_key", "aux_rand32"]);
  assert.deepEqual(native.sign.inputs, ["secret_key", "message32", "aux_rand32"]);
  assert.deepEqual(native.verify.inputs, ["signature", "message32", "public_key_xonly"]);
  for (const width of ["SECP256K1_SECRET_KEY_LEN", "BIP340_SCHNORR_MESSAGE_LEN",
    "BIP340_SCHNORR_AUX_RAND_LEN", "BIP340_SCHNORR_SIGNATURE_LEN", "BIP340_SCHNORR_PUBLIC_KEY_LEN"]) {
    const changed = structuredClone(descriptor);
    const modules = changed.file.flatMap(file => file.options?.["[reallyme.crypto.contract.v1.constant_registry]"]?.modules ?? []);
    const module = modules.find(item => item.nativeModule === "secp256k1");
    module.constants.find(item => item.nativeName === width).unsignedValue = "31";
    const metadata = parseContractConstantsDescriptor(changed);
    assert.throws(() => bip340Provider(views, metadata.modules), /invalid BIP-340 width/u);
  }
});
