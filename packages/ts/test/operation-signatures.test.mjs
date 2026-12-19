// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import * as ts from "typescript/ast";
import { API } from "typescript/sync";

function signatures(api, file) {
  const text = readFileSync(new URL("../src/" + file, import.meta.url), "utf8");
  const lease = api.createSourceFile(file, text);
  try {
    return argumentsByMethod(lease.sourceFile);
  } finally {
    lease.dispose();
  }
}

function argumentsByMethod(root) {
  const methods = new Map();
  function visit(node) {
    const signature = ts.isMethodDeclaration(node) ? node
      : ts.isPropertySignatureDeclaration(node) && node.type && ts.isFunctionTypeNode(node.type) ? node.type : undefined;
    if (signature) {
      const name = node.name.getText();
      assert.equal(methods.has(name), false, name);
      methods.set(name, signature.parameters.map(param => param.name.getText()));
    }
    node.forEachChild(visit);
  }
  visit(root);
  return methods;
}

// Strict function types cannot distinguish adjacent Uint8Array arguments.
test("provider methods bind each buffer to the generated argument position", context => {
  const api = new API();
  context.after(() => api.close());
  const expected = signatures(api, "gen/operations.ts");
  assert.ok(expected.size > 0);
  const actual = new Map();
  for (const file of ["cryptoFacadeSymmetric.ts", "cryptoFacadeAsymmetric.ts"]) {
    for (const [name, args] of signatures(api, file)) {
      assert.equal(actual.has(name), false, name);
      actual.set(name, args);
    }
  }
  assert.deepEqual(actual, expected);
});
