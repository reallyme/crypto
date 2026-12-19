// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { swiftChaChaRoute, swiftFacadeBinds, swiftProviderNames } from "./swift_provider_routes.mjs";

const read = path => readFileSync(new URL("../packages/swift/Sources/ReallyMeCrypto/" + path, import.meta.url), "utf8");
const fail = message => assert.fail(message);

test("provider catalog excludes unrelated path literals and rejects unmapped cases", () => {
  const source = read("gen/ProviderCatalog.swift");
  const providers = swiftProviderNames(source, fail);
  assert.ok(providers.has("Secure Enclave/Keychain"));
  assert.ok(!providers.has("/"));
  assert.throws(() => swiftProviderNames(source.replace('case cryptoKit = "CryptoKit"', "case cryptoKit"), fail),
    /invalid or repeated/u);
});

test("both facade overloads must forward each buffer to the declared provider", () => {
  const source = read("gen/CryptoFacadeOperations.swift");
  const matches = text => swiftFacadeBinds(text, "ReallyMeHmac", "authenticate");
  assert.ok(matches(source));
  assert.ok(!matches(source.replace("ReallyMeHmac.authenticate(", "Other.authenticate(")));
  assert.ok(!matches(source.replace("Self.authenticate(", "Self.verifyMac(")));
  assert.ok(!matches(source.replace(/(ReallyMeHmac\.authenticate\(\s*algorithm,\s*key: )key/u, "$1message")));
  assert.ok(!matches(source + source));
});

test("native ChaCha routes include the implementation and exclude adjacent Rust providers", () => {
  const source = read("gen/AeadProviders.swift");
  const implementation = read("SealChaCha20Poly1305.swift");
  const route = body => swiftChaChaRoute(source, [{ source: body }], fail);
  assert.doesNotMatch(route(implementation), /ReallyMeRustCAbi|rustCAbiLibrary/u);
  assert.match(route(implementation + "\nlet ffi = rustCAbiLibrary"), /rustCAbiLibrary/u);
  assert.throws(() => route(implementation.replace("ChaChaPoly.open(", "Other.open(")), /missing Swift CryptoKit/u);
  assert.throws(() => swiftChaChaRoute(source, [], fail), /expected one Swift/u);
  assert.throws(() => swiftChaChaRoute(source.replace("return try sealValidated(", "return try openValidated("),
    [{ source: implementation }], fail), /missing Swift CryptoKit/u);
});
