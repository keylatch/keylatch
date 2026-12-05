// Runs the command the desktop app installed and checks that it is the bundle's own: the
// version `keylatch --version` prints must be the one the bundled keylatch prints. It looks
// the command up the way a new terminal does, because a running process keeps the PATH it
// started with: ~/.local/bin on Linux, and the user PATH value in the registry on Windows.
//
// Usage: bun tests/e2e/desktop/cli-version.mjs <path to the app binary>
// Run it after wizard.mjs, which clicks "Install command line tool".

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";

const application = resolve(process.argv[2] ?? "");
if (!process.argv[2]) {
  console.error("usage: bun tests/e2e/desktop/cli-version.mjs <path to the app binary>");
  process.exit(2);
}
const windows = process.platform === "win32";
const bundled = join(dirname(application), windows ? "keylatch.exe" : "keylatch");
if (!existsSync(bundled)) fail(`no bundled keylatch beside the app: ${bundled}`);

/** The PATH a terminal opened now would get. */
function newTerminalPath() {
  if (!windows) return [join(homedir(), ".local", "bin"), process.env.PATH ?? ""].join(delimiter);
  const out = execFileSync("reg", ["query", "HKCU\\Environment", "/v", "Path"], { encoding: "utf8" });
  const match = out.match(/^\s*Path\s+REG_(EXPAND_)?SZ\s+(.*?)\s*$/im);
  if (!match) fail("the user PATH is not set in the registry");
  const user = match[2].replace(/%([^%]+)%/g, (whole, name) => process.env[name] ?? whole);
  return [user, process.env.PATH ?? ""].join(delimiter);
}

function version(program, path) {
  // Windows names the variable Path; setting PATH beside it would leave two.
  const key = Object.keys(process.env).find((name) => name.toUpperCase() === "PATH") ?? "PATH";
  return execFileSync(program, ["--version"], { encoding: "utf8", env: { ...process.env, [key]: path }, timeout: 30000 }).trim();
}

function fail(message) {
  console.error(`e2e: FAILED: ${message}`);
  process.exit(1);
}

const expected = version(bundled, process.env.PATH ?? "");
const configured = JSON.parse(readFileSync(new URL("../../../src-tauri/tauri.conf.json", import.meta.url), "utf8")).version;
if (!expected.startsWith(`keylatch ${configured} (`)) fail(`the bundled keylatch prints ${JSON.stringify(expected)}, want version ${configured}`);

const found = version("keylatch", newTerminalPath());
if (found !== expected) fail(`keylatch --version prints ${JSON.stringify(found)}, the bundle prints ${JSON.stringify(expected)}`);
console.log(`e2e: keylatch --version: ${found}`);
