// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { posix } from "node:path";
import { test } from "node:test";
import {
  isArrayBindingPattern,
  isArrowFunction,
  isCallExpression,
  isFunctionDeclaration,
  isFunctionTypeNode,
  isImportDeclaration,
  isMethodDeclaration,
  isObjectLiteralExpression,
  isPropertyAccessExpression,
  isPropertyAssignment,
  isPropertySignatureDeclaration,
  isReturnStatement,
  isShorthandPropertyAssignment,
  isSpreadAssignment,
  isVariableDeclaration,
} from "typescript/ast";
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
    const signature = isMethodDeclaration(node) ? node
      : isPropertySignatureDeclaration(node) && node.type && isFunctionTypeNode(node.type) ? node.type : undefined;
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
function importsOf(root, file) {
  const imports = new Map();
  for (const statement of root.statements) {
    if (!isImportDeclaration(statement)) continue;
    const path = statement.moduleSpecifier.text.replace(/^\.\//u, "").replace(/\.js$/u, ".ts");
    for (const binding of statement.importClause?.namedBindings?.elements ?? []) {
      imports.set(binding.name.getText(), posix.join(posix.dirname(file), path));
    }
  }

  return imports;
}

function delegatedArguments(api, root, file) {
  const imports = importsOf(root, file);
  const methods = argumentsByMethod(root);

  function add(name, params) {
    assert.equal(methods.has(name), false, name);
    methods.set(name, params.map(param => param.name.getText()));
  }

  function follow(node) {
    if (isSpreadAssignment(node)) {
      const factory = node.expression;
      const binding = factory.expression.getText();
      const path = imports.get(binding);
      assert.deepEqual(factory.arguments.map(arg => arg.getText()), ["resolveWasmProvider"]);
      signatures(api, path, source => {
        const fn = source.statements.find(item => isFunctionDeclaration(item) && item.name.getText() === binding);
        const result = fn.body.statements.find(isReturnStatement).expression;
        assert.ok(isObjectLiteralExpression(result));
        for (const property of result.properties) {
          const name = property.name.getText();
          if (binding === "bindOperationResponses") {
            const callback = property.initializer;
            assert.ok(isArrowFunction(callback) && isCallExpression(callback.body));
            assert.equal(callback.parameters.length, 1);
            assert.equal(callback.body.expression.getText(), "execute");
            assert.deepEqual(callback.body.arguments.map(arg => arg.getText()),
              [JSON.stringify(name), callback.parameters[0].name.getText()]);
            const execute = fn.body.statements.find(item => isFunctionDeclaration(item) &&
              item.name.getText() === "execute");
            const checked = execute.body.statements.find(isReturnStatement).expression;
            assert.equal(checked.expression.getText(), "readIndependentProviderBytesInRange");
            assert.equal(checked.arguments[0].getText(), "provider[method](request)");
            add(name, callback.parameters);
          } else if (binding === "bindKeyWrap") {
            const call = property.body.statements.find(isReturnStatement).expression;
            assert.equal(call.expression.getText(), "aesKwOperations." + name.replace(/Key$/u, ""));
            assert.deepEqual(call.arguments.map(arg => arg.getText()),
              ["selected", ...property.parameters.slice(1).map(arg => arg.name.getText()), "provider"]);
            add(name, property.parameters);
          } else if (binding === "bindAead") {
            const call = property.body.statements.find(isReturnStatement).expression;
            assert.equal(call.expression.getText(), name);
            assert.deepEqual(call.arguments.map(arg => arg.getText()),
              ["resolve", ...property.parameters.map(arg => arg.name.getText())]);
            add(name, property.parameters);
          } else {
            assert.equal(binding, "bindAsymmetricProvider");
            const rsa = name === "verifyRsa";
            const callback = property.initializer;
            assert.equal(callback.parameters[0].getText(), "...args");
            assert.equal(callback.body.expression.getText(), rsa ? name : "hpkeOperations." + name);
            assert.deepEqual(callback.body.arguments.map(arg => arg.getText()),
              rsa ? ["resolve", "...args"] : ["resolve", '"unsupported-algorithm"', "...args"]);
            // The actual provider destructures the forwarded tuple. Check its
            // element order even when every parameter has the same byte type.
            const target = importsOf(source, path).get(rsa ? name : "hpkeOperations");
            signatures(api, target, provider => {
              function inspect(item) {
                if ((isMethodDeclaration(item) || isVariableDeclaration(item)) && item.name.getText() === name) {
                  const params = rsa ? item.initializer.parameters : item.parameters;
                  const tuple = params.at(-1);
                  assert.ok(tuple.dotDotDotToken && isArrayBindingPattern(tuple.name));
                  add(name, tuple.name.elements);
                }
                item.forEachChild(inspect);
              }
              inspect(provider);
            });
          }
        }
      });
    } else if (isPropertyAssignment(node) || isShorthandPropertyAssignment(node)) {
      const name = node.name.getText();
      const target = node.initializer ?? node.name;
      const factory = isCallExpression(target);
      const binding = factory ? target.expression : isPropertyAccessExpression(target) ? target.expression : target;
      if (!imports.has(binding.getText())) return;
      if (isPropertyAccessExpression(target)) assert.equal(target.name.getText(), name);
      signatures(api, imports.get(binding.getText()), source => {
        function implementation(item) {
          if (isFunctionDeclaration(item) && item.name?.getText() === (factory ? binding.getText() : name)) {
            if (!factory) add(name, item.parameters);
            else {
              const result = item.body.statements.find(isReturnStatement);
              assert.ok(isArrowFunction(result.expression));
              add(name, result.expression.parameters);
            }
          } else if (isVariableDeclaration(item) && item.name.getText() === name &&
                     item.initializer && isArrowFunction(item.initializer)) {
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
  const actual = new Map();
  for (const file of ["gen/cryptoFacadeSymmetric.ts", "gen/cryptoFacadeAsymmetric.ts"]) {
    for (const [name, args] of signatures(api, file, root => delegatedArguments(api, root, file))) {
      assert.equal(actual.has(name), false, name);
      actual.set(name, args);
    }
  }
  assert.deepEqual(actual, expected);
});
