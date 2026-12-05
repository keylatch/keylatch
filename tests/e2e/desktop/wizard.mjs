// Drives the first-run wizard of the built desktop app through tauri-driver, against the
// real sidecar and a fresh configuration directory. It walks all six steps and the
// finish page, reading every title from the shared onboarding copy, and checks that a
// step which cannot succeed on a CI runner (a keychain without a keyring, a try with no
// connection) shows its next command instead of failing silently.
//
// Usage: bun tests/e2e/desktop/wizard.mjs <path to the app binary>
// Environment:
//   TAURI_DRIVER    the tauri-driver program (default: tauri-driver)
//   NATIVE_DRIVER   msedgedriver (Windows, required)
//   E2E_ARTIFACTS   directory for failure screenshots (default: e2e-artifacts)
//
// On Windows the test starts the app itself with the WebView2 DevTools endpoint open and
// attaches msedgedriver to it, instead of having msedgedriver launch the app. The endpoint
// is opened through the test's environment only; the app never opens one.

import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Session, sleep } from "./webdriver.mjs";

const application = resolve(process.argv[2] ?? "");
const port = 4444;
const artifacts = resolve(process.env.E2E_ARTIFACTS ?? "e2e-artifacts");
const document = JSON.parse(readFileSync(new URL("../../../web/src/lib/onboardingCopy.json", import.meta.url), "utf8"));
const copy = document.paths.desktop;
const ui = document.ui;

if (!process.argv[2]) {
  console.error("usage: bun tests/e2e/desktop/wizard.mjs <path to the app binary>");
  process.exit(2);
}

// A configuration directory of its own, so the run starts with nothing set up. The app
// passes its environment to the sidecar.
const configDir = mkdtempSync(join(tmpdir(), "keylatch-e2e-"));
process.env.KEYLATCH_CONFIG_DIR = configDir;

const windows = process.platform === "win32";
const devtoolsPort = 9222;
if (windows && !process.env.NATIVE_DRIVER) {
  console.error("e2e: set NATIVE_DRIVER to msedgedriver.exe");
  process.exit(2);
}
const driver = windows
  ? spawn(process.env.NATIVE_DRIVER, [`--port=${port}`], { stdio: ["ignore", "inherit", "inherit"] })
  : spawn(process.env.TAURI_DRIVER ?? "tauri-driver", ["--port", String(port)], { stdio: ["ignore", "inherit", "inherit"] });
const driverExit = new Promise((resolveExit) => driver.once("exit", resolveExit));
let app = null;

const step = (id) => `//*[@data-step="${id}"]`;
const button = (id, label) => `${step(id)}//button[normalize-space(.)="${label}"]`;

async function main() {
  await waitForDriver();
  const session = windows ? await attachToApp() : await Session.create(`http://127.0.0.1:${port}`, application);
  try {
    await walk(session);
  } catch (error) {
    mkdirSync(artifacts, { recursive: true });
    writeFileSync(join(artifacts, "failure.png"), await session.screenshot().catch(() => Buffer.alloc(0)));
    throw error;
  } finally {
    await session.close().catch(() => {});
  }
}

async function waitForDriver() {
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(`http://127.0.0.1:${port}/status`)).ok) return;
    } catch {
      // not listening yet
    }
    await sleep(200);
  }
  throw new Error("the WebDriver server did not start");
}

/** Starts the app with its WebView2 DevTools endpoint open and attaches msedgedriver to it. */
async function attachToApp() {
  app = spawn(application, [], {
    env: { ...process.env, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${devtoolsPort}` },
    stdio: ["ignore", "inherit", "inherit"],
  });
  let exited = null;
  app.once("exit", (code) => (exited = code ?? "a signal"));
  for (let i = 0; i < 300; i++) {
    if (exited !== null) throw new Error(`the app exited (${exited}) before its web view started`);
    try {
      const res = await fetch(`http://127.0.0.1:${devtoolsPort}/json/version`);
      if (res.ok) {
        log(`WebView2 ${(await res.json()).Browser}`);
        return Session.attach(`http://127.0.0.1:${port}`, `127.0.0.1:${devtoolsPort}`);
      }
    } catch {
      // the web view has not started yet
    }
    await sleep(200);
  }
  throw new Error("the app's web view opened no DevTools endpoint");
}

/** Waits for a step to show, with its title from the shared copy. */
async function onStep(s, id) {
  const element = await s.until(`the ${id} step`, () => s.xpath(step(id)));
  const heading = await s.until(`the ${id} heading`, () => s.xpath(`${step(id)}//h1|${step(id)}//h2`));
  const text = await s.text(heading);
  if (!text.includes(copy[id].title)) throw new Error(`the ${id} step is titled ${JSON.stringify(text)}, want ${JSON.stringify(copy[id].title)}`);
  log(`${id}: ${text}`);
  return element;
}

async function press(s, id, label) {
  const element = await s.until(`the "${label}" button of ${id}`, () => s.xpath(button(id, label)));
  await s.click(element);
}

/** Reads the error a step shows and requires it to name a command to run next. */
async function expectNextCommand(s, id) {
  const alert = await s.until(`an error with a next command on ${id}`, () => s.xpath(`${step(id)}//*[@role="alert"][@data-error-code]`));
  const text = await s.text(alert);
  if (!new RegExp(`${ui.error_next}\\s*keylatch\\b`).test(text)) throw new Error(`the ${id} error names no next command: ${JSON.stringify(text)}`);
  log(`${id}: error shown with its next command`);
}

async function walk(s) {
  // 1. Vault: three choices in order, then the keychain. On a runner with no keyring it
  // fails with the next command and the step is skipped.
  await onStep(s, "vault");
  const radios = await s.findAll("css selector", `[data-step="vault"] input[name="vault"]`);
  const ids = [];
  for (const radio of radios) ids.push(await s.attribute(radio, "value"));
  if (ids.join(",") !== "keychain,1password,bitwarden") throw new Error(`the vault choices are ${ids.join(",")}`);
  await press(s, "vault", ui.vault_use);
  const outcome = await s.until("the vault to be set or refused", async () => {
    if (await s.xpath(step("connect"))) return "set";
    if (await s.xpath(`${step("vault")}//*[@role="alert"][@data-error-code]`)) return "refused";
    return null;
  });
  if (outcome === "refused") {
    await expectNextCommand(s, "vault");
    await press(s, "vault", ui.skip);
  }

  // 2. Connect: the catalog search lists providers; nothing is connected on a runner.
  await onStep(s, "connect");
  const search = await s.until("the provider search", () => s.css(`[aria-label="${ui.connect_find}"]`));
  await s.type(search, "open");
  await s.until("provider results", async () => (await s.findAll("css selector", `[aria-label="${ui.connect_list}"] li`)).length > 0);
  await press(s, "connect", ui.skip);

  // 3. Broker: installing needs an operating system prompt, which a runner cannot
  // answer. The step must offer its choice (or say why the broker is unavailable).
  await onStep(s, "broker");
  if (await s.xpath(button("broker", ui.continue))) await press(s, "broker", ui.continue);
  else await press(s, "broker", ui.broker_no);

  // 4. Agents: the list loads; leave it.
  await onStep(s, "agents");
  await press(s, "agents", ui.skip);

  // 5. Check: doctor runs on its own and shows a summary.
  await onStep(s, "check");
  await s.until("the doctor summary", async () => (await s.xpath(`${step("check")}//p[@role="status"]`)) || (await s.xpath(`${step("check")}//*[@role="alert"]`)));
  await press(s, "check", ui.continue);

  // 6. Try: with no connection the request fails with its next command.
  await onStep(s, "try");
  await press(s, "try", ui.try_send);
  await s.until("the test request to end", async () => (await s.xpath(`${step("try")}//*[@role="alert"][@data-error-code]`)) || (await s.xpath(`${step("try")}//*[@aria-label="${ui.try_response}"]`)));
  if (await s.xpath(`${step("try")}//*[@role="alert"][@data-error-code]`)) {
    await expectNextCommand(s, "try");
    await press(s, "try", ui.skip);
  } else {
    await press(s, "try", ui.try_finish);
  }

  // The finish page.
  await s.until("the finish page", () => s.xpath(`//*[normalize-space(.)="${ui.done_title}"]`));
  await s.until("the dashboard button", () => s.xpath(`//button[normalize-space(.)="${ui.done_home}"]`));
  log(`finish: ${ui.done_title}`);

  // The desktop app offers to install the command line tool it bundles. The runner has none,
  // so the shell must install it; the next workflow step runs the installed command.
  const install = await s.until("the install button", () => s.xpath(`//button[normalize-space(.)="Install command line tool"]`));
  await s.click(install);
  const answer = await s.until("the install answer", () => s.xpath(`//*[@data-testid="install-cli"]//*[@data-status]`));
  const status = await s.attribute(answer, "data-status");
  if (status !== "installed") throw new Error(`installing the command line tool ended as ${status}: ${JSON.stringify(await s.text(answer))}`);
  log("finish: command line tool installed");
}

function log(message) {
  console.log(`e2e: ${message}`);
}

let failed = false;
try {
  await main();
  log("the wizard walked all six steps");
} catch (error) {
  failed = true;
  console.error(`e2e: FAILED: ${error.stack ?? error}`);
} finally {
  app?.kill();
  driver.kill();
  await Promise.race([driverExit, sleep(5000)]);
}
process.exit(failed ? 1 : 0);
