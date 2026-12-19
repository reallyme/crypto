// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import * as ts from "typescript/ast";
import { API } from "typescript/sync";

function signatures(api, file, inspect = argumentsByMethod) {
  const text = readFileSync(new URL("../src/" + file, import.meta.url), "utf8");
  const lease = api.createSourceFile(file, text);
  try {
    return inspect(lease.sourceFile);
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

// Follow the facade's actual imports. Checking the contextual function
// type alone would miss a swap between two identically typed arguments.
function delegatedArguments(api, root) {
  const imports = new Map();
  const methods = new Map();
  for (const statement of root.statements) {
    if (!ts.isImportDeclaration(statement)) continue;
    const path = statement.moduleSpecifier.text.replace(/^\.\//u, "").replace(/\.js$/u, ".ts");
    for (const binding of statement.importClause?.namedBindings?.elements ?? []) {
      imports.set(binding.name.getText(), path);
    }
  }

  function add(name, params) {
    assert.equal(methods.has(name), false, name);
    methods.set(name, params.map(param => param.name.getText()));
  }

  function follow(node) {
    if (ts.isSpreadAssignment(node)) {
      const factory = node.expression;
      assert.equal(factory.expression.getText(), "bindOperationResponses");
      signatures(api, imports.get(factory.expression.getText()), source => {
        function response(property) {
          if (ts.isPropertyAssignment(property)) {
            const name = property.name.getText();
            const callback = property.initializer.arguments[1];
            assert.equal(callback.body.expression.getText(), "provider." + name);
            assert.equal(callback.body.arguments.length, 1);
            assert.equal(callback.body.arguments[0].getText(), callback.parameters[1].name.getText());
            add(name, callback.parameters.slice(1));
          }
          property.forEachChild(response);
        }
        response(source);
      });
    } else if (ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)) {
      const name = node.name.getText();
      const target = node.initializer ?? node.name;
      const factory = ts.isCallExpression(target);
      const binding = factory ? target.expression : ts.isPropertyAccessExpression(target) ? target.expression : target;
      if (!imports.has(binding.getText())) return;
      if (ts.isPropertyAccessExpression(target)) assert.equal(target.name.getText(), name);
      signatures(api, imports.get(binding.getText()), source => {
        function implementation(item) {
          if (ts.isFunctionDeclaration(item) && item.name?.getText() === (factory ? binding.getText() : name)) {
            if (!factory) add(name, item.parameters);
            else {
              const result = item.body.statements.find(ts.isReturnStatement);
              assert.ok(ts.isArrowFunction(result.expression));
              add(name, result.expression.parameters);
            }
          } else if (ts.isVariableDeclaration(item) && item.name.getText() === name &&
                     item.initializer && ts.isArrowFunction(item.initializer)) {
            add(name, item.initializer.parameters);
          }
          item.forEachChild(implementation);
        }
        implementation(source);
      });
    }
    node.forEachChild(follow);
  }
  follow(root);
  return methods;
}

// Strict function types cannot distinguish adjacent Uint8Array arguments.
test("provider methods bind each buffer to the generated argument position", context => {
  const api = new API();
  context.after(() => api.close());
  const expected = signatures(api, "gen/operations.ts");
  assert.ok(expected.size > 0);
  const actual = signatures(api, "cryptoFacadeSymmetric.ts", root => delegatedArguments(api, root));
  for (const file of ["cryptoFacadeSymmetric.ts", "cryptoFacadeAsymmetric.ts"]) {
    for (const [name, args] of signatures(api, file)) {
      assert.equal(actual.has(name), false, name);
      actual.set(name, args);
    }
  }
  assert.deepEqual(actual, expected);
});
