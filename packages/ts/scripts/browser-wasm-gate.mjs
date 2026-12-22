// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { setTimeout as delay } from "node:timers/promises";

const launchAttempts = 2;

export class BrowserGateError extends Error {}

// Retry only startup. Never repeat a failed assertion in a fresh browser.
async function startBrowser(launch) {
  for (let attempt = 0; attempt < launchAttempts; attempt += 1) {
    try {
      return await launch();
    } catch {
      // Driver diagnostics may include paths, environment or page content.
    }
  }
  throw new BrowserGateError("Chromium did not start");
}

async function exercise(browser, url, verify) {
  const page = await browser.newPage();
  let failed = false;
  page.on("console", message => {
    if (message.type() === "error") failed = true;
  });
  page.on("pageerror", () => { failed = true; });
  const response = await page.goto(url);
  if (response?.ok() !== true || page.url() !== url) throw new BrowserGateError("unexpected test page");
  // The driver returns the result of this invocation directly. Page logs
  // can never act as a completion signal or substitute for a successful test.
  const result = await page.evaluate(verify);
  if (result !== true || failed) throw new BrowserGateError("browser WASM verification failed");
}

export async function runBrowserGate(launch, url, verify, timeoutMs) {
  const browser = await startBrowser(launch);
  const controller = new AbortController();
  try {
    const timeout = delay(timeoutMs, undefined, { signal: controller.signal }).then(() => {
      throw new BrowserGateError("browser WASM test timed out");
    });
    await Promise.race([exercise(browser, url, verify), timeout]);
  } finally {
    controller.abort();
    await browser.close();
  }
}
