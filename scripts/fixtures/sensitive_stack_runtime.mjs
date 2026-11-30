// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const directory = process.argv[2];
const { default: initialize } = await import(
  pathToFileURL(directory + "/sensitive_stack_probe.js").href
);
const wasm = await initialize({
  module_or_path: readFileSync(directory + "/sensitive_stack_probe_bg.wasm"),
});
const patterns = [
  [0x17, 0x2b, 0x39, 0x4d, 0x53, 0x67, 0x71, 0x89],
  [0xbd, 0x81, 0x93, 0xe7, 0xf9, 0xcd, 0xdb, 0x23],
];
const operations = [
  ["stack_check_small", undefined],
  ["stack_check_large", undefined],
  ["stack_check_small_error", 42n],
  ["stack_check_large_error", 42n],
];
function positions() {
  const bytes = new Uint8Array(wasm.memory.buffer);
  const found = [];
  for (let offset = 0; offset <= bytes.length - patterns[0].length; offset += 1) {
    if (patterns.some((pattern) => pattern.every((byte, index) => bytes[offset + index] === byte) ||
        pattern.every((byte, index) => bytes[offset + pattern.length - 1 - index] === byte))) {
      found.push(offset);
    }
  }
  return found;
}
assert.equal("__stack_pointer" in wasm, false);
assert.equal(wasm.stack_check_input(0, 0x53677189, 0x172b394d), 1);
// Exclude only the persistent input owner. Excluding every address observed
// before the control could conceal scratch left by the input setter itself.
const persistentInput = wasm.stack_check_input_address();
let controls = 0;
for (let field = 0; field < 12; field += 1) {
  assert.equal(wasm.stack_check_input(field, 0x53677189, 0x172b394d), 1);
  const expected = wasm.stack_check_control();
  const observed = positions().filter((offset) => offset !== persistentInput).length;
  assert.ok(observed > 0);
  controls += observed;
  for (const [name, result] of operations) {
    assert.equal(wasm[name](), result ?? expected);
    assert.deepEqual(positions().filter((offset) => offset !== persistentInput), []);
  }
}
assert.ok(controls > 0);
console.log("STACK_RUNTIME_VALID wasm fields=12 controls=" + controls + " retained=0");
