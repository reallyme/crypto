// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { sdkOperations } from "./generate_sdk_operations.mjs";
import { format, header, origin } from "./generate_rust_views.mjs";

// JNI byte arrays are indistinguishable at link time. Resolve the native
// permutation by field name before emitting the signature and its call.
function entry(owner, name, shape, status, selector, body, order = shape.inputs) {
  const fields = order.map(key => shape.inputs.find(input => input === key));
  if (fields.includes(undefined) || fields.length !== shape.inputs.length || new Set(fields).size !== fields.length) {
    throw new TypeError("invalid JNI argument permutation " + name);
  }
  return [
    "/// Kotlin " + name + " adapter.",
    "#[no_mangle]",
    'pub extern "system" fn Java_me_really_crypto_ReallyMeRust' + owner + "_" + name + "Native<'local>(",
    "env: EnvUnowned<'local>, _class: JClass<'local>, selector: jint,",
    ...fields.map(field => field + ": JByteArray<'local>,"),
    ") -> jbyteArray {",
    "run(env, " + status + "_status, |" + (fields.length ? "env" : "_env") + "| {",
    "let algorithm = " + selector + "(selector)?;",
    ...body(fields, shape.outputs),
    "}) }",
  ];
}

function pair(outputs) {
  return "pair(" + outputs.map(field => "&result." + field).join(", ") + ")";
}

function readInputs(fields) {
  return fields.map(field => "let " + field + " = input(env, &" + field + ")?;");
}

function protocols({signature, kem}) {
  const lines = [...header];
  for (const [module, family] of [["signature", signature], ["kem", kem]]) {
    const generate = family.generate_keypair;
    const derive = family.generate_keypair_from_seed;
    if (generate.inputs.length || generate.outputs.join() !== derive.outputs.join()) {
      throw new TypeError("incompatible JNI keypair operations");
    }
    // A null reference requests fresh key material. An empty array remains
    // a derivation request and must pass the provider's length checks.
    lines.push(...entry("Protocols", module + "KeyPair", derive, "key_management", module + "_algorithm",
      ([key], outputs) => [
        "let result = if " + key + ".is_null() { " + module + "::generate_key_pair(algorithm)? } else {",
        ...readInputs([key]),
        module + "::derive_key_pair(algorithm, &" + key + ")? };",
        pair(outputs),
      ]));
  }
  for (const [method, order] of [["sign", ["secret_key", "message"]], ["verify", ["public_key", "message", "signature"]]]) {
    lines.push(...entry("Protocols", method, signature[method], method, "signature_algorithm",
      (fields, outputs) => [
        ...readInputs(fields),
        "signature::" + method + "(algorithm, &" + fields.join(", &") + ")" +
          (outputs.length ? ".map(Zeroizing::new)" : "?; Ok(Zeroizing::new(Vec::new()))"),
      ], order));
  }
  lines.push(...entry("Protocols", "encapsulate", kem.encapsulate, "kem_encapsulation", "kem_algorithm",
    (fields, outputs) => [...readInputs(fields), "let result = kem::encapsulate(algorithm, &" + fields[0] + ")?;", pair(outputs)]));
  lines.push(...entry("Protocols", "decapsulate", kem.decapsulate, "kem_decapsulation", "kem_algorithm",
    fields => [...readInputs(fields), "kem::decapsulate(algorithm, &" + fields.join(", &") + ")"]));
  // The conformance request has already been shape-checked by bufferProjections.
  lines.push("/// Deterministic KEM encapsulation for conformance tests.",
    '#[cfg(feature = "test-vectors")]', "#[no_mangle]",
    'pub extern "system" fn Java_me_really_crypto_ReallyMeProtocolConformance_encapsulateNative<\'local>(',
    "env: EnvUnowned<'local>, _class: JClass<'local>, algorithm: jint,",
    "public_key: JByteArray<'local>, randomness: JByteArray<'local>, ) -> jbyteArray {",
    "run(env, kem_encapsulation_status, |env| { let algorithm = kem_algorithm(algorithm)?;",
    ...readInputs(["public_key", "randomness"]),
    "let result = kem::encapsulate_derand(algorithm, &public_key, &randomness)?;",
    pair(kem.encapsulate.outputs), "}) }");
  return format(lines);
}

function agreement({deriveAgreement, agreement}) {
  const project = (method, shape, status, body) => entry("KeyAgreement", method, shape, status, "algorithm", body);
  return format([...header,
    ...project("generateKeyPair", {inputs: [], outputs: deriveAgreement.outputs}, "key_management",
      (_, outputs) => ["let result = key_agreement::generate_key_pair(algorithm)?;", pair(outputs)]),
    ...project("derivePublicKey", deriveAgreement, "key_management", (fields, [publicKey]) => [
      ...readInputs(fields),
      "let result = key_agreement::derive_key_pair(algorithm, &" + fields[0] + ")?;",
      "Ok(Zeroizing::new(result." + publicKey + "))",
    ]),
    ...project("deriveSharedSecret", agreement, "key_agreement", fields => [
      ...readInputs(fields),
      "key_agreement::derive_shared_secret(algorithm, &" + fields[1] + ", &" + fields[0] + ")",
    ]),
  ]);
}

export function jniBindings(document, views, files) {
  const operations = new Map(Array.from(sdkOperations(document), op => [op.key, op]));
  files.set("kotlin_result.rs", format([...header,
    "/// Return the status-envelope version before the JVM admits a native provider.",
    "#[allow(unsafe_code)]", "#[no_mangle]",
    "pub extern \"system\" fn Java_me_really_crypto_ReallyMeRustNativeProvider_probeNative<'local>(",
    "_env: EnvUnowned<'local>, _class: jni::objects::JClass<'local>,",
    ") -> jni::sys::jint { crypto_core::contract_constants::kotlin_transport::KOTLIN_RESULT_ABI_VERSION }",
  ]));
  files.set("kotlin_hpke.rs", hpkeEntries(document.file.find(file => file.name === origin), operations));
  files.set("kotlin_argon2id.rs", kdfEntry(operations.get("argon2id_derive"), "Argon2id", "deriveKey"));
  files.set("kotlin_kmac.rs", kdfEntry(operations.get("kmac256_derive"), "Kmac", "deriveKmac256"));
  files.set("kotlin_proto.rs", responseEntries());
  files.set("kotlin_post_quantum.rs", protocols(views));
  files.set("kotlin_key_agreement.rs", agreement(views));
}

// JNI selector scalars and byte arrays must match the JVM declaration even
// when their presentation names differ from the wire fields.
function kdfEntry(operation, owner, method) {
  const args = operation.inputs.filter(f => f.name !== "algorithm").map(field => {
    const name = field.name === "output_length" ? "output_len" : field.name;
    return [name, field.type === "TYPE_BYTES" ? "JByteArray<'local>" : "jint"];
  });
  return format([...header, "/// Kotlin " + owner + " derivation.", "#[no_mangle]",
    'pub extern "system" fn Java_me_really_crypto_ReallyMe' + owner + "_" + method + "Native<'local>(",
    "mut env: EnvUnowned<'local>, _class: JClass<'local>,",
    ...args.map(([name, type]) => name + ": " + type + ","),
    ") -> jbyteArray {",
    "let outcome = env.with_env(|env| derive_native(env, " + args.map(([name]) => name).join(", ") + "));",
    "crate::kotlin_result::finish_derivation(&mut env, outcome.into_outcome())", "}"]);
}

function responseEntries() {
  const lines = [...header];
  for (const json of [false, true]) {
    const suffix = json ? "Json" : "";
    const limit = json ? "MAX_CRYPTO_PROTO_JSON_BYTES" : "MAX_CRYPTO_PROTO_MESSAGE_BYTES";
    const process = "process_operation_response" + (json ? "_json" : "") + "_request";
    lines.push("/// Return the binary CryptoOperationResponse for a " + (json ? "ProtoJSON" : "protobuf") + " request.",
      "#[no_mangle]", 'pub extern "system" fn Java_me_really_crypto_ReallyMeCryptoOperationResponseNative_processOperationResponse' +
        suffix + "Native<'local>(",
      "env: EnvUnowned<'local>, class: JClass<'local>, request: JByteArray<'local>,",
      ") -> jbyteArray { process_operation_response(env, class, request, " + limit +
      ", MAX_CRYPTO_OPERATION_RESPONSE_BYTES, " + process + ") }");
  }
  return format(lines);
}

function hpkeEntries(schema, operations) {
  const lines = [...header];
  const parameters = schema.messageType.find(m => m.name === "HpkeSuiteIdentifier").field;
  if (parameters.length !== 3 || parameters.some((field, i) => field.name !== ["kem", "kdf", "aead"][i] ||
      field.number !== i + 1 || field.label !== "LABEL_OPTIONAL" || field.oneofIndex !== undefined ||
      field.proto3Optional || field.type !== "TYPE_ENUM" ||
      field.typeName !== ".reallyme.crypto.v1.Hpke" + ["Kem", "Kdf", "Aead"][i] + "Id")) {
    throw new TypeError("invalid HPKE suite selectors");
  }
  const conformance = schema.messageType.find(m => m.name === "CryptoHpkeBaseSealConformanceRequest").field;
  if (conformance.map(f => f.name).join() !== "suite,recipient_public_key,encapsulation_randomness,info,aad,plaintext" ||
      conformance.some((f,i) => f.number !== i + 1 || f.label !== "LABEL_OPTIONAL" || f.proto3Optional ||
        f.oneofIndex !== undefined || (i === 0 ? f.type !== "TYPE_MESSAGE" ||
          f.typeName !== ".reallyme.crypto.v1.HpkeSuiteIdentifier" : f.type !== "TYPE_BYTES"))) {
    throw new TypeError("invalid deterministic HPKE request");
  }
  for (const [method, testOnly] of [["Seal", false], ["Open", false], ["Seal", true]]) {
    const operation = operations.get("hpke_" + method.toLowerCase());
    const fields = operation.inputs.slice(1).map(f => f.name);
    if (testOnly) fields.push(conformance[2].name);
    const owner = testOnly ? "ProtocolConformance" : "RustProtocols";
    const target = testOnly ? "reallyme_crypto::operations::hpke::seal_base_derand" : method.toLowerCase() + "_base";
    const request = testOnly ? "reallyme_crypto::hpke::HpkeDerandSealRequest" : "Hpke" + method + "Request";
    const outputs = operation.outputs.slice(1).map(f => f.name);
    if (method === "Open" && outputs.join() !== "plaintext") throw new TypeError("unexpected HPKE plaintext owner");
    lines.push("/// Kotlin HPKE " + method + (testOnly ? " for conformance tests." : "."),
      ...(testOnly ? ['#[cfg(feature = "test-vectors")]'] : []), "#[no_mangle]",
      'pub extern "system" fn Java_me_really_crypto_ReallyMe' + owner + "_hpke" + method + "Native<'local>(",
      "env: EnvUnowned<'local>, _class: JClass<'local>,", ...parameters.map(f => f.name + ": jint,"),
      ...fields.map(f => f + ": JByteArray<'local>,"), ") -> jbyteArray {",
      "run(env, hpke_status, |env| {", "let suite = suite(kem, kdf, aead)?;",
      ...fields.map(f => "let " + f + " = " + (f === "ciphertext" ? "hpke_ciphertext" : "input") + "(env, &" + f + ")?;"),
      "let result = " + target + "(&" + request + " { suite,",
      ...fields.map(f => (f === "recipient_secret_key" ? "recipient_private_key" : f) + ": &" + f + ","),
      "})?;", method === "Seal" ? pair(outputs) : "Ok(result.plaintext)", "}) }");
  }
  return format(lines);
}
