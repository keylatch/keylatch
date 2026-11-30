# Custom secrets

A custom secret lets the gateway call any HTTPS API with a key you hold, without
writing a provider template or rebuilding keylatch. It is three things: the value
(or an `op://`, `aws-sm://` or `hashivault://` reference to it), the hosts and
paths it may be sent to, and how it is injected into the request.

Custom secrets are defined with commands only. Keylatch does not load template
files from disk.

## Commands

```bash
# Value typed at a hidden prompt on your terminal (never as an argument, never piped)
keylatch connection add acme --custom --value-stdin \
  --host api.acme.example --path /v1 --method GET --method POST \
  --header "Authorization: Bearer {value}" --base-url-env ACME_BASE_URL

# Reference kept in a password manager; keylatch stores only the reference
keylatch connection add acme --custom --ref op://Private/acme/key \
  --host api.acme.example --query api_key

keylatch connection add --custom      # no name: asks for the name, hosts and rule step by step
keylatch connection list              # name, hosts, injection kind, source (stored or reference scheme)
keylatch connection show acme         # rules only, never the value
keylatch connection add acme --custom --replace ...   # change the rules and/or rotate the value or reference
keylatch connection remove acme       # removes the rules and the stored value
```

| Flag | Meaning |
|------|---------|
| `--value-stdin` / `--ref <uri>` | Exactly one. With `--value-stdin` you type the value at a hidden prompt on your terminal; a reference is validated locally and not resolved at add time. |
| `--host <host>` | Allowed upstream host, repeatable, at most 16. HTTPS only, exact DNS names (no wildcards). The first host receives `/sdk/<name>/v1/` requests; every listed host is reachable at `/sdk/<name>/h/<host>/`. |
| `--path <prefix>` | Allowed upstream path prefix, repeatable. Default `/`. A prefix matches whole segments: `/v1` allows `/v1` and `/v1/x`, not `/v1beta`. |
| `--method <M>` | Allowed HTTP method, repeatable. Default: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS. TRACE and CONNECT are never allowed. |
| `--header "<Name>: <format>"` | Put the value in a header. `{value}` marks the place, e.g. `Authorization: Bearer {value}` or `X-Api-Key: {value}`. |
| `--query <param>` | Put the value in this query parameter. |
| `--basic <user>` | Send HTTP basic auth with this user name and the value as the password. |
| `--base-url-env <ENV>` | Env var that `keylatch run` sets to the gateway URL (first host) for this secret. Must look like `*_BASE_URL`, `*_API_URL`, `*_URL`, `*_ENDPOINT` or `*_HOST`. |

`--replace` changes an existing secret. Give all rule flags again; add `--value-stdin`
(typed at the prompt) or `--ref` to rotate the value, or omit both to keep the stored
one. The value is written before the rules. Without `--replace`, a duplicate name is
refused.

Exactly one of `--header`, `--query` and `--basic` is required.

Adding or replacing a custom secret needs a human at a terminal and the approver
passphrase (set with `keylatch policy approvals`): keylatch asks for the value at a
hidden prompt, then for the passphrase. A value piped in
(`printf ... | keylatch connection add --custom --value-stdin`) does not work, because
stdin is not a terminal, and neither does adding from inside an LLM session. `remove`
is also refused inside an LLM session (exit 2). `connection list` and
`connection show` are metadata only and work everywhere; `keylatch doctor` lists
custom secrets by name, state, hosts, injection kind and source.

## How requests are served

The gateway serves a custom secret at `/sdk/<name>/v1/<path>`, which it forwards to
`https://<first host>/<path>`. Any other listed host is reached at
`/sdk/<name>/h/<host>/<path>`; the host segment must equal a listed host exactly
(no case change, trailing dot, port, `user@`, encoded slash or IP form), otherwise
the answer is 404 and nothing is sent upstream. `keylatch connection show` prints the
gateway path for each host. Paths, methods and the injection rule apply to every
listed host, and the key is sent to all of them: list only hosts that should receive it.

- the path must match an allowed prefix and the method an allowed method, or the
  gateway answers 404 and nothing is sent upstream. A percent-encoded `%2F` in the
  path reaches the gateway decoded and is sent upstream as `/`;
- the caller's `Authorization` header (the gateway session token), `x-keylatch-*`
  headers, cookies and any credential-looking header or query parameter are
  dropped or refused, and the stored credential is injected per the rule;
- redirects are not followed, so the credential cannot be sent to another origin;
  the 3xx response is returned to the caller;
- every listed host passes the same SSRF check as provider hosts, on each request:
  it must be on the secret's host list and resolve to a public address;
- if the upstream echoes the credential back (in the body, any header or a
  `Location`), the gateway replaces it with `****`, including its URL-encoded
  (either hex case), JSON-escaped, HTML-escaped and base64 basic-auth forms. A
  response larger than the size limit is answered with 502 rather than cut short, so
  a truncated body cannot hide an echo. Values must be at least 8 characters, so the
  masking cannot hit unrelated text;
- every request writes the usual gateway audit event, with the secret's
  capability (`<name>.request`), host, method and path. The query string and the
  value are never logged.

`keylatch run` sets the `--base-url-env` variable (default `<NAME>_BASE_URL`) to
`http://<gateway>/sdk/<name>/v1`, so an SDK that appends `/chat` reaches
`https://<first host>/chat`. Add any path prefix the API needs to that base URL.
Custom secrets allow no commands by default; pass `--allow <command>` to
`keylatch run`.

Restart the gateway after adding or removing a secret; it reads the rules at start.

## App catalog

The binary carries a catalog of popular API-key apps, so the hosts and the injection
rule need not be written by hand. An entry is only a preset for `connection add --custom`:

```bash
keylatch connection add                           # on a terminal: search the catalog and pick an app
keylatch connection add groq                      # prompts for the key
keylatch connection add groq --ref op://Private/groq/key
```

`connection add` stores the app as a custom secret named after its id, with the entry's hosts,
rule and base-URL env var. Storage, host enforcement, redirects, scrubbing, agent
sessions and approval are exactly those of any custom secret described here; the
catalog adds no trust. The hosts and rule are printed before the key is read. An
entry marked unverified has not been checked against the vendor's documentation, so
`connection add` asks for a `y` on a terminal, or `--accept-unverified` without one; neither
replaces approval. A catalog id never shadows a provider template id: `connection add <id>` uses
the template when both exist.

The gateway forwards `/sdk/<name>/v1/<path>` to `https://<host>/<path>`. When an API
keeps its endpoints under a prefix (for example `/v1` or `/api`), an SDK whose base URL
is the gateway URL must include that prefix in the path it requests: set the base URL
to `http://<gateway>/sdk/<name>/v1/<prefix>` or add the prefix to each request.

### Entry files

Entries live in `internal/appcatalog/entries/<category>.jsonl`, one JSON object per
line; the file name (without `.jsonl`) is the category and every entry in it must
name that category. They are compiled into the binary.

```json
{"app":"groq","name":"Groq","category":"ai","aliases":["groqcloud"],"hosts":["api.groq.com"],"inject":{"kind":"header","name":"Authorization","format":"Bearer {value}"},"base_url_env":"GROQ_BASE_URL","key_url":"https://console.groq.com/keys","source":"https://console.groq.com/docs/api-reference","verified":true}
```

| Field | Rule |
|-------|------|
| `app` | The id and the custom secret name: lowercase kebab-case, unique, and not a provider template id. |
| `name` | Display name, 1 to 64 characters. |
| `category` | Lowercase letters, digits and hyphens; equals the file name. |
| `aliases` | Optional, at most 8, lowercase, unique across the catalog and never another entry's id. |
| `hosts` | Exact lowercase DNS names, as for `--host`: no wildcard, IP literal, port or scheme. The first receives base-URL traffic. |
| `inject` | `kind` is `header` (with `name` and a `format` holding `{value}` once), `query` or `basic` (each with `name`). |
| `base_url_env` | Optional env var that `keylatch run` sets to the gateway URL; same rule as `--base-url-env`. |
| `key_url` | HTTPS page where the key is created. |
| `source` | HTTPS vendor documentation or machine-readable spec the entry was taken from. Required. |
| `verified` | `true` only when the hosts and the auth header were checked against `source`. |

Unknown fields are rejected. Check files with:

```bash
go test ./internal/cli -run TestEmbeddedCatalogIsValid                      # the entries built into this binary
go test ./internal/cli -run TestEmbeddedCatalogIsValid ./entries ./ai.jsonl # files, or directories of .jsonl files
```

Every problem is printed as `file:line: message`, and any problem exits non-zero. The
check also fails an id that is a provider template id. Continuous integration runs it
without arguments.

## Storage

The value (or reference) is stored in the configured backend at
`default/custom/<name>/value`. The rules are kept in `custom-secrets.json` in the
keylatch config directory (mode 0600, edited under an advisory file lock that a command waits for at most 30
seconds, then fails naming the lock file; on platforms without file locks, currently
anything but Linux, macOS and the BSDs, there is no lock and two simultaneous
commands can lose each other's change); the file never
contains the value. Anyone who can write to the config directory can change the rules
without the approver passphrase: the passphrase protects against agent sessions, not
against write access to your own config directory.

## Validation

- Names are kebab-case (`^[a-z][a-z0-9-]{0,62}$`) and must not match a provider
  template or an existing custom secret.
- Hosts must be exact DNS names: no wildcards, no IP literals (including decimal and
  hex forms), no `localhost` or private suffixes such as `.local`, `.internal`,
  `.lan`, no port, scheme or path, and not a public suffix such as `co.uk`.
- Paths are plain prefixes without `..`, empty segments, query or encoding.
- Header names cannot be `Host`, `Content-Length`, `Cookie` or other framing and
  routing headers.

## Limits

Custom secrets inject one static credential. They do not support OAuth or other
token exchange, request signing (AWS SigV4, HMAC), mTLS or multi-field
credentials. Use a [provider template](./provider-templates.md) for those.

## Agent sessions

An agent in an LLM session may use a custom secret, but only within its rules: the
host, path prefixes and methods set when it was added. Anything else gets 404 and
nothing is sent upstream. The agent never sees the value.

An agent cannot add, replace or remove a custom secret: the command is refused inside
an LLM session (exit 2), and nothing is saved. Add the secret yourself at a terminal.
Entries that an earlier release left pending are dropped when keylatch loads the
rules, and `keylatch doctor` lists them so you can add them again.

The usual flow is that you start the agent. Two ways work, and neither needs `--allow`
from inside the session (`keylatch run --allow` is refused in LLM sessions):

- Run the agent under `keylatch run <name> --allow <agent command> -- <agent command>`
  outside an LLM session. The agent gets `--base-url-env` (or `<NAME>_BASE_URL`)
  pointing at `http://<gateway>/sdk/<name>/v1` and a session token granting `<name>.*`.
- Mint a token yourself, for example `keylatch gateway token create my-agent --allow NAME.request`
  with `NAME` the secret's name, and give it to the agent as its gateway token. A token created inside an LLM session
  is marked as one and is still accepted for custom secrets.
