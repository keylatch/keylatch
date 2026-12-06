---
title: Scripts
description: Call provider APIs from shell, Python and Node.js scripts with keylatch run, without the script ever holding the provider key.
---

# Scripts

`keylatch run` is the envelope for any script that calls a provider API. In [gateway mode](../modes/gateway.md), the default for API-key services, the script receives a gateway URL and a short-lived session token instead of the provider key, so the key never appears in the script, the shell history, a process listing or an agent's context.

- Only `KEYLATCH_GATEWAY_URL` and `KEYLATCH_GATEWAY_TOKEN` (plus the SDK variables a provider template declares) are added to the child's environment.
- The token expires with the session. A leaked token cannot be replayed after that.
- `--clean-env` strips every host variable except `PATH`, `HOME`, `USER`, `SHELL`, `TERM`, `LANG` and the injected ones. Keep more with `--extra NAME`.

The injected and blocked variables are listed in [Environment variables](../cli/environment.md).

## Prerequisites

```bash
keylatch setup
keylatch connection add openrouter
keylatch gateway up --detach
keylatch gateway status
```

The gateway must be running for gateway mode. Modes that are served by `keylatchd` (placeholders, adapters, minted credentials) need `keylatchd serve` instead; see the [modes overview](../runtime-modes.md).

## Write and run a script

<Tabs>
  <Tab title="Shell">
    ```bash
    #!/usr/bin/env bash
    # call_provider.sh: keylatch run sets KEYLATCH_GATEWAY_URL and KEYLATCH_GATEWAY_TOKEN.
    curl -sf \
      -H "Authorization: Bearer ${KEYLATCH_GATEWAY_TOKEN}" \
      -H "Content-Type: application/json" \
      -d @- \
      "${KEYLATCH_GATEWAY_URL}/v1/chat/completions" <<'EOF'
    {"model": "openai/gpt-4o", "messages": [{"role": "user", "content": "Hello from Keylatch"}]}
    EOF
    ```

    ```bash
    keylatch run --clean-env --runtime gateway openrouter -- bash call_provider.sh
    ```

    Use a quoted heredoc so the JSON is not subject to shell expansion.
  </Tab>
  <Tab title="Python">
    ```python
    # call_provider.py
    import json, os, urllib.request

    url = os.environ["KEYLATCH_GATEWAY_URL"]
    token = os.environ["KEYLATCH_GATEWAY_TOKEN"]
    payload = json.dumps({
        "model": "openai/gpt-4o",
        "messages": [{"role": "user", "content": "Hello from Keylatch"}],
    }).encode()
    req = urllib.request.Request(
        f"{url}/v1/chat/completions",
        data=payload,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req) as resp:
        print(json.load(resp)["choices"][0]["message"]["content"])
    ```

    ```bash
    keylatch run --clean-env --runtime gateway openrouter -- python3 call_provider.py
    ```

    A child your script starts inherits the two variables, so `subprocess.run` needs nothing extra. The complete example is [`fetch_data.py`](../integrations/examples/python/fetch_data.py).
  </Tab>
  <Tab title="Node.js">
    ```js
    // call_provider.mjs
    const url = process.env.KEYLATCH_GATEWAY_URL;
    const token = process.env.KEYLATCH_GATEWAY_TOKEN;
    if (!url || !token) {
      console.error("Not running inside keylatch run.");
      process.exit(1);
    }
    const res = await fetch(new URL("/v1/chat/completions", url), {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "openai/gpt-4o",
        messages: [{ role: "user", content: "Hello from Keylatch" }],
      }),
    });
    console.log((await res.json()).choices[0].message.content);
    ```

    ```bash
    keylatch run --clean-env --runtime gateway openrouter -- node call_provider.mjs
    ```

    The complete TypeScript example is [`fetchData.ts`](../integrations/examples/node/fetchData.ts).
  </Tab>
</Tabs>

## Call one action without a child process

```bash
keylatch run openrouter --action list-models
keylatch run openrouter --action list-models --json
```

`--action` calls one named action of the provider through the gateway and prints the result. No child process runs, so no script can see even the session token.

## Preview what a run injects

```bash
keylatch run --dry-run openrouter -- python3 call_provider.py
keylatch run --dry-run --json openrouter -- python3 call_provider.py
```

`--dry-run` shows which variables would be injected and what would run, and starts nothing.

## Scripts in CI

In CI, use a service account and a job identity rather than an interactive session. See [CI](ci.md).
