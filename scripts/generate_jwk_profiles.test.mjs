// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { jwkSdkViews, jwkViews } from "./generate_jwk_views.mjs";
import { jwkProfiles, rustAdmissionProfiles, rustSpecialization, sdkDescriptor } from "./generate_jwk_profiles.mjs";

const document = sdkDescriptor();

test("Rust and SDK JWK readers reject missing admission limits", () => {
  for (const field of ["maxKeys", "maxMembers", "maxCanonicalJcsBytes", "maxJsonInputBytes", "maxIgnoredJsonDepth"]) {
    const changed = structuredClone(document);
    const registry = changed.file.find(file => file.name.endsWith("/jwk.proto"));
    delete registry.options["[reallyme.crypto.sdk.v1.jwk_limits]"][field];
    assert.throws(() => jwkViews(document, "", changed), /invalid SDK JWK limits/u);
    assert.throws(() => jwkSdkViews(document, "", changed), /invalid SDK JWK limits/u);
  }
});

test("JWK extension readers honor a tighter schema depth without raising the stack budget", () => {
  const metadata = structuredClone(document);
  const registry = metadata.file.find(file => file.name.endsWith("/jwk.proto"));
  const limits = registry.options["[reallyme.crypto.sdk.v1.jwk_limits]"];
  for (const depth of [0, -1, 1.5, 33, "32"]) {
    limits.maxIgnoredJsonDepth = depth;
    assert.throws(() => jwkViews(document, "", metadata), /invalid SDK JWK limits/u);
  }
  limits.maxIgnoredJsonDepth = 8;
  assert.match(jwkViews(document, "", metadata).get("read_jwk.rs"), /Self \{ remaining: 8 \}/u);
});

test("JWK admission and encoding advance together with the profile and reject ambiguous SLH families", () => {
  const metadata = structuredClone(document);
  const registry = metadata.file.find(file => file.name.endsWith("/jwk.proto"));
  const entries = registry.options["[reallyme.crypto.sdk.v1.jwk_profile]"];
  entries.find(item => item.key === "KEY_ALGORITHM_ED25519").joseAlgorithm = "TestAlg";
  const generated = jwkViews(document, "", metadata);
  for (const filename of ["ed25519_encoders.rs", "key_profiles.rs", "key_identity.rs"]) {
    assert.match(generated.get(filename), /"TestAlg"/u);
    assert.doesNotMatch(generated.get(filename), /"EdDSA"/u);
  }
  const missing = structuredClone(document);
  const keys = missing.file.flatMap(file => file.enumType ?? []).find(type => type.name === "KeyAlgorithm");
  keys.value = keys.value.filter(entry => entry.name !== "KEY_ALGORITHM_SLH_DSA_SHAKE_256F");
  assert.throws(() => jwkViews(missing, "", metadata), /review SLH-DSA JWK admission/u);
});

test("Rust profile labels are single source tokens even when a projection is malformed", () => {
  const profiles = jwkProfiles(document, document);
  const entry = profiles.find(item => item.id === "ED25519");
  assert.ok(entry);
  const admission = rustAdmissionProfiles(document, profiles);
  assert.match(admission.get("key_identity.rs").join("\n"), /Shape::Akp, "", "/u);
  const specialize = kty => rustSpecialization("Ed25519Jwk", "OkpJwk", [{ key: "kty" }], [{ ...entry, kty }]);
  assert.ok(specialize("OKP").includes('kty: "OKP".to_owned(),'));
  for (const value of [undefined, null, 7, "", "A\nB", 'A"B', "A\\B", "A\u0000B", "A\u2028B", "K"]) {
    assert.throws(() => rustAdmissionProfiles(document, [{ ...entry, alg: value }]), /invalid Rust JWK label/u);
    assert.throws(() => specialize(value), /invalid Rust JWK label/u);
  }
});
