// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { startStaticServer } from "./browser-test-server.mjs";
import { BrowserGateError, runBrowserGate } from "./browser-wasm-gate.mjs";

const packageDirectory = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const browserTestTimeoutMs = 45_000;
const chromeStartupTimeoutMs = 30_000;

const chromeCandidates = [
  process.env.REALLYME_CRYPTO_CHROME_PATH,
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/Applications/Chromium.app/Contents/MacOS/Chromium",
  "/usr/bin/google-chrome",
  "/usr/bin/google-chrome-stable",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
].filter((candidate) => typeof candidate === "string" && candidate.length > 0);

const fail = (message) => {
  process.stderr.write(`${message}\n`);
  process.exit(1);
};

const chromeExecutable = chromeCandidates.find((candidate) => existsSync(candidate));
if (chromeExecutable === undefined) {
  fail("Chrome or Chromium is required for the browser WASM release gate.");
}

// This entire function runs inside the browser, without Node globals.
async function verifyWasm() {
  class BrowserVectorError extends Error {}
  const assert = (condition, code) => {
    if (!condition) {
      throw new BrowserVectorError(code);
    }
  };
  const toHex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

  const wasm = await import("/dist/wasm/reallyme_crypto_wasm.js");
  const { ReallyMeAead } = await import("/dist/gen/aead.js");
  const { wasmHost } = await import("/dist/wasmProvider.js");
  const { ReallyMeCryptoError } = await import("/dist/errors.js");
  await wasm.default();
  wasmHost.installReallyMeWasmProvider(wasm);

  // NIST SP 800-38D AES-GCM test case 2 crosses the package facade and the
  // generated WASM module under the browser's real fetch and module loader.
  const key = new Uint8Array(16);
  const nonce = new Uint8Array(12);
  const aad = new Uint8Array(0);
  const plaintext = new Uint8Array(16);
  const sealed = ReallyMeAead.seal("AES-128-GCM", key, nonce, aad, plaintext);
  assert(toHex(sealed) ===
    "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf",
    "aes-gcm-browser-vector");
  const opened = ReallyMeAead.open("AES-128-GCM", key, nonce, aad, sealed);
  assert(toHex(opened) === toHex(plaintext), "aes-gcm-browser-open");

  const tampered = sealed.slice();
  tampered[0] ^= 1;
  let rejected = false;
  try {
    ReallyMeAead.open("AES-128-GCM", key, nonce, aad, tampered);
  } catch (error) {
    rejected = error instanceof ReallyMeCryptoError &&
      error.code === "authentication-failed";
  }
  assert(rejected, "aes-gcm-browser-tamper-rejection");
  key.fill(0);
  nonce.fill(0);
  plaintext.fill(0);
  tampered.fill(0);
  sealed.fill(0);
  opened.fill(0);

  return true;
}

const launch = () => chromium.launch({
  executablePath: chromeExecutable,
  headless: true,
  chromiumSandbox: true,
  timeout: chromeStartupTimeoutMs,
});

async function run() {
  const { server, port } = await startStaticServer({
    packageDirectory,
    testPage: () => '<!doctype html><meta charset="utf-8"><link rel="icon" href="data:,">',
  });
  try {
    await runBrowserGate(launch, `http://127.0.0.1:${port}/browser-wasm-test.html`, verifyWasm, browserTestTimeoutMs);
  } finally {
    server.close();
  }
}

try {
  await run();
  process.stdout.write("browser WASM release gate passed\n");
} catch (error) {
  fail(error instanceof BrowserGateError ? error.message : "browser WASM release gate failed");
}
