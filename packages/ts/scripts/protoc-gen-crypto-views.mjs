// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { create, fromBinary, toBinary, toJson } from "@bufbuild/protobuf";
import { CodeGeneratorRequestSchema, CodeGeneratorResponseSchema, FileDescriptorSetSchema } from "@bufbuild/protobuf/wkt";
import { contractOutputs } from "../../../scripts/generate_error_contract.mjs";
import { responseAdmission } from "../../../scripts/generate_wire_limits.mjs";
import { jsonAdmission } from "../../../scripts/generate_json_admission.mjs";
import { publicFacade, wireMessages } from "../../../scripts/generate_protobuf.mjs";
import { format, header } from "../../../scripts/generate_rust_views.mjs";
import { fixtureDescriptor, kotlinVectorViews, swiftVectorViews, vectorViews } from "../../../scripts/generate_vector_views.mjs";
import { wasmExports } from "../../../scripts/generate_wasm_declarations.mjs";
import { sdkViews } from "../../../scripts/generate_sdk_views.mjs";
import { jwkViews } from "../../../scripts/generate_jwk_views.mjs";
import { packageRequests } from "../../../scripts/generate_request_views.mjs";
import { aeadViews } from "../../../scripts/generate_aead_views.mjs";
import { nativeBufferBindings } from "../../../scripts/generate_buffer_bindings.mjs";
import { keyWrapBindings, keyWrapViews } from "../../../scripts/generate_key_wrap_views.mjs";

const limit = 16 * 1024 * 1024;
const response = create(CodeGeneratorResponseSchema, { supportedFeatures: 1n });
try {
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > limit) throw new RangeError("descriptor exceeds limit");
    chunks.push(chunk);
  }
  const request = fromBinary(CodeGeneratorRequestSchema, Buffer.concat(chunks));
  const descriptors = create(FileDescriptorSetSchema, { file: request.protoFile });
  const document = toJson(FileDescriptorSetSchema, descriptors);
  let output;
  if (!request.parameter) output = keyWrapViews(document);
  else if (request.parameter === "ffi") output = new Map([["key_wrap.rs", keyWrapBindings(document).rust], ...nativeBufferBindings(document, "ffi")]);
  else if (request.parameter === "wasm") output = wasmExports(document);
  else if (request.parameter === "fixtures") {
    output = new Map([["models.rs", vectorViews(document, fixtureDescriptor())]]);
  } else if (request.parameter === "swift-fixtures") {
    output = new Map([["VectorFixtures.swift", swiftVectorViews(document, fixtureDescriptor())]]);
  } else if (request.parameter === "kotlin-fixtures") {
    output = new Map([["VectorFixtures.kt", kotlinVectorViews(document, fixtureDescriptor())]]);
  } else if (request.parameter.startsWith("sdk=")) {
    output = sdkViews(document, request.parameter.slice(4));
  } else if (request.parameter === "contract") {
    const { rust, wireRust, constantsRust, constantsContract } = contractOutputs();
    output = new Map([
      ["json_admission.rs", jsonAdmission(document)],
      ["response_admission.rs", responseAdmission(document, constantsContract)],
      ["public.rs", format([publicFacade(document)])],
      ["error_contract.rs", rust],
      ["wire_error.rs", wireRust],
      ["wire_messages.rs", wireMessages(document)],
      ["contract_constants.rs", constantsRust],
    ]);
  } else if (request.parameter === "hpke-constants") {
    output = new Map([["hpke_contract_constants.rs", contractOutputs().hpkeRust]]);
  } else if (request.parameter === "jwk") {
    output = jwkViews(document, header.slice(0, 4).join("\n") + "\n");
  } else if (request.parameter.startsWith("requests=")) {
    output = packageRequests(document, request.parameter.slice("requests=".length));
  } else output = aeadViews(document, request.parameter);
  response.file = create(CodeGeneratorResponseSchema, {
    file: Array.from(output, ([name, content]) => ({ name, content })),
  }).file;
} catch {
  response.error = "Cannot generate Crypto native views from the supplied schema";
}
process.stdout.write(toBinary(CodeGeneratorResponseSchema, response));
