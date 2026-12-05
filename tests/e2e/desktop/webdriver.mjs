// A small W3C WebDriver client: just what the desktop wizard test needs, with no
// package to install. It talks to tauri-driver, which forwards to the platform's
// native driver (WebKitWebDriver on Linux), or to msedgedriver directly on Windows.

const ELEMENT = "element-6066-11e4-a52e-4f735466cecf";

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export class Session {
  constructor(base, id) {
    this.base = base;
    this.id = id;
  }

  static async create(base, application) {
    const res = await call("POST", `${base}/session`, {
      capabilities: { alwaysMatch: { browserName: "wry", "tauri:options": { application } } },
    });
    return new Session(base, res.value.sessionId);
  }

  /**
   * Attaches msedgedriver to a WebView2 that is already running with its DevTools
   * endpoint at debuggerAddress (host:port).
   */
  static async attach(base, debuggerAddress) {
    const res = await call("POST", `${base}/session`, {
      capabilities: { alwaysMatch: { browserName: "webview2", "ms:edgeOptions": { debuggerAddress } } },
    });
    return new Session(base, res.value.sessionId);
  }

  async request(method, path, body) {
    return (await call(method, `${this.base}/session/${this.id}${path}`, body)).value;
  }

  async find(using, value) {
    try {
      const found = await this.request("POST", "/element", { using, value });
      return found[ELEMENT];
    } catch (error) {
      if (error.code === "no such element") return null;
      throw error;
    }
  }

  async findAll(using, value) {
    return (await this.request("POST", "/elements", { using, value })).map((e) => e[ELEMENT]);
  }

  css(selector) {
    return this.find("css selector", selector);
  }

  xpath(expression) {
    return this.find("xpath", expression);
  }

  async text(element) {
    return this.request("GET", `/element/${element}/text`);
  }

  async attribute(element, name) {
    return this.request("GET", `/element/${element}/attribute/${name}`);
  }

  async click(element) {
    await this.request("POST", `/element/${element}/click`, {});
  }

  async type(element, text) {
    await this.request("POST", `/element/${element}/value`, { text });
  }

  async url() {
    return this.request("GET", "/url");
  }

  async screenshot() {
    return Buffer.from(await this.request("GET", "/screenshot"), "base64");
  }

  async close() {
    await call("DELETE", `${this.base}/session/${this.id}`);
  }

  /** Polls until `probe` returns something other than null, undefined or false. */
  async until(description, probe, timeoutMs = 60_000) {
    const deadline = Date.now() + timeoutMs;
    let last;
    while (Date.now() < deadline) {
      try {
        const value = await probe();
        if (value) return value;
      } catch (error) {
        last = error;
      }
      await sleep(250);
    }
    throw new Error(`timed out waiting for ${description}${last ? `: ${last.message}` : ""}`);
  }
}

async function call(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: body === undefined ? {} : { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    const error = new Error(`${method} ${url}: ${payload.value?.error ?? res.status}: ${payload.value?.message ?? ""}`);
    error.code = payload.value?.error;
    throw error;
  }
  return payload;
}
