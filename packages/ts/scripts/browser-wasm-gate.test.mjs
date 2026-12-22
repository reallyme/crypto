// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { test } from "node:test";
import { runBrowserGate } from "./browser-wasm-gate.mjs";

const url = "http://127.0.0.1:8080/browser-wasm-test.html";

function fixture() {
  const page = Object.assign(new EventEmitter(), {
    goto: async () => ({ ok: () => true }),
    url: () => url,
    evaluate: async verify => verify(),
  });
  const state = { launches: 0, closed: 0 };
  const launch = async () => {
    state.launches += 1;
    return { newPage: async () => page, close: async () => { state.closed += 1; } };
  };
  return { page, state, launch };
}

test("startup can retry once and closes a successfully tested browser", async () => {
  const { launch, state } = fixture();
  let attempts = 0;
  await runBrowserGate(async () => {
    attempts += 1;
    if (attempts === 1) throw new TypeError("startup");
    return launch();
  }, url, () => true, 1000);
  assert.equal(attempts, 2);
  assert.deepEqual(state, { launches: 1, closed: 1 });
});

test("startup errors are bounded and do not expose driver output", async () => {
  let attempts = 0;
  await assert.rejects(runBrowserGate(async () => {
    attempts += 1;
    throw new TypeError("local information");
  }, url, () => true, 1000), { message: "Chromium did not start" });
  assert.equal(attempts, 2);
});

test("only an explicit success on the expected page passes", async () => {
  for (const change of [
    page => { page.goto = async () => null; },
    page => { page.goto = async () => ({ ok: () => false }); },
    page => { page.url = () => "about:blank"; },
    page => { page.evaluate = async () => "true"; },
    page => { page.evaluate = async () => { throw new TypeError("fixture"); }; },
    page => { page.evaluate = async () => { page.emit("console", { type: () => "error" }); return true; }; },
    page => { page.evaluate = async () => { page.emit("pageerror"); return true; }; },
  ]) {
    const { page, launch, state } = fixture();
    change(page);
    await assert.rejects(runBrowserGate(launch, url, () => true, 1000));
    assert.deepEqual(state, { launches: 1, closed: 1 });
  }
});

test("a stalled page is closed and never retried", async () => {
  const { launch, state } = fixture();
  await assert.rejects(runBrowserGate(launch, url, () => new Promise(() => {}), 10), /timed out/u);
  assert.deepEqual(state, { launches: 1, closed: 1 });
});
