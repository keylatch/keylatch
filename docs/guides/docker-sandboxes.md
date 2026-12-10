---
title: Give a Docker Sandbox GitHub access for one repository
description: One command lets an agent in a Docker Sandbox use one GitHub repository through a one-hour token it never sees, and says what Keylatch can and cannot check on this path.
---

# Give a Docker Sandbox GitHub access for one repository

```bash
keylatch setup sbx my-sandbox
```

You pick one repository and approve once. Keylatch then registers a helper with Docker Sandboxes (`sbx`). Whenever the sandbox needs GitHub, `sbx` runs the helper on your computer, the helper asks the local gateway for a one-hour GitHub token for that repository, and `sbx` puts it into the sandbox's GitHub requests itself. The agent in the sandbox does not see it. The command ends with a request from inside the sandbox that GitHub answers only with a credential, even for a public repository (the push advertisement of the repository); "Finished" appears only if that worked.

## What you need

- Docker Sandboxes (`sbx`) with a sandbox of that name, on Linux or macOS.
- GitHub connected. `keylatch setup sbx` starts [`keylatch setup github`](../cli-reference.md) when it is not.
- The gateway running. If its `github_mint` connection or a `mint_policy` that lists the repository is missing, `keylatch setup sbx` shows that one change (turning on the GitHub connection, adding the repository to `allow_repos`) and asks for the same approval as `keylatch gateway apply`; nothing is written without it. See [Give a VM agent GitHub access](vm-github-access.md#2-describe-what-the-gateway-serves) for the file it edits. The default `callers` list stays as it is, but the approval must be backed by the platform's own confirmation (polkit, Touch ID or Windows Hello). Without one, or if the policy spells out its own `callers`, add `"human"` to `callers` in the `mint_policy`. `keylatch setup sbx` checks this before it asks you anything and says so in one sentence and prints the exact change: take the `config` part of `keylatch gateway status --json` into a file, add `"human"` to `connections.<name>.mint_policy.callers`, and run `keylatch gateway apply -f` on it. That change is not made for you.
- The gateway listening on a loopback address, which is the default.

## What it does not give you

- **Keylatch cannot check or record each request the sandbox makes.** `sbx` sends them with the token; Keylatch sees only each time the token is asked for. The paths that run through the gateway or the placeholder listener are stronger.
- **A program that runs as you may be able to run the helper.** The helper refuses an AI agent session, but a program that hides what it is can run it, or read the private folder, and get a token for the same repository. The token is limited to that one repository and lasts one hour.
- **`sbx` decides where the token goes.** Keylatch cannot make it send the token only to GitHub.
- **With the pass the sandbox can read and change code and pull requests in that repository**, nothing else: the token is cut to contents (write), pull requests (write) and metadata (read), and to the policy's own ceiling when that is lower. The right to ask for passes stays on this computer for up to 30 days while it is used.
- **Another local user could take the gateway's port while the gateway is down.** On Linux the helper checks that every socket listening on the gateway's port belongs to your user and sends nothing otherwise. On macOS and Windows it cannot check, so keep the gateway running or use a port only you can bind (a port of 1024 or above is open to any local user).

## What is stored

In `~/.config/keylatch/sbx/<sandbox>/`, mode 0700:

- `grant.json`, mode 0600: the repository and a gateway token that can do one thing, ask for a GitHub token for that repository.
- `github-helper`, mode 0700: a two-line script that holds no secret. The folder must stay outside the sandbox's writable mounts; do not mount it into a sandbox.

## When the pass runs out

The gateway token lives one hour and lengthens each time it is used, for up to 30 days. `sbx` asks for a new GitHub token about every 55 minutes, which is a use. If nothing used it for an hour (the computer slept, `sbx` was stopped), the helper prints nothing and says on stderr:

```text
keylatch: The GitHub pass for "my-sandbox" ran out or was revoked: it lasts one hour without use. Run: keylatch setup sbx my-sandbox
```

Run that command again. There is no timer that keeps the pass alive, and the lifetimes are not longer than for any other token. To end access, run `keylatch gateway token revoke sbx-my-sandbox` and `sbx secret rm github --sandbox my-sandbox`.

## For a security review

**The limit is signed.** A gateway token can carry a `repos` claim. It names the only repositories the token may mint for. The claim is covered by the token's signature and repeated in the store record, whose MAC covers it. The store record cannot widen or drop it: a record that disagrees with the claim is refused as edited, even when it is sealed again. Renewing a token by use changes only its expiry, never the claim.

**Releases without the limit refuse the token.** A limited token carries one capability, `github.mint.repository`, and no other, and `HasCapability` answers true for nothing else. A release that does not know the limit asks for `github.mint` by exact match, so it answers `capability_mismatch` instead of reading the unknown claim as no limit. Its record MAC cannot match either, because it does not know the field. Every other route also refuses the token, since none of them asks for that capability.

**The caller rule.** A token created at a terminal has the caller kind `human`, and the default `mint.github_app` policy allows only `service` and `host`. The default is not widened for a terminal answer, because any program that owns a terminal and hides what it is can give one. The token's signed claim records how the person approved (the presence method). `POST /mint/github` accepts a `human` token whose claim names exactly one repository when the request names that repository, the person approved with the platform's own confirmation (a method that starts with `tty+`), and the policy lists no `callers` of its own. With a terminal-only approval it stays refused unless the owner's `mint_policy` lists `"human"` in `callers`; a policy that spells out `callers` (even `["service","host"]`) is the owner's choice and gets no exception. Everything else applies as for any caller: the deny list, the owner and repository allow lists, the permission ceiling, the lifetime limit, the audit requirement and the refusal of agent sessions. A limited token may ask for at most contents (write), pull requests (write) and metadata (read), cut to the policy's ceiling; naming anything more is refused, and naming nothing gets that cut ceiling. A token limited to several repositories and a `host` or `service` token get no exception. The person's approval of that one repository, shown on screen and recorded, and its platform backing are what the exception rests on.

**The agent guard.** The Go hook denies agent commands that name `sbx-credential`, and the shell guards list `~/.config/keylatch` among the protected paths, where the grant and helper live.

**The gateway's port.** See the Linux listener check above; elsewhere it is a documented gap.

**One approval.** Creating the token needs the same terminal approval as any gateway token, naming the sandbox and the repository. Agent sessions are refused first.

## Not verified

These depend on `sbx` and were not tried against a real sandbox: that `sbx secret set github --command` applies the token to `git` as well as to API calls, that `curl` exists in the sandbox, that `sbx exec` can run it, that GitHub answers 401 to the push advertisement without a credential and 200 with the pass (this could not be checked against GitHub here), how `sbx secret ls` prints a registered secret, and that no workspace of the sandbox mounts the folder above. If the sandbox has no `curl`, it says so and the result is "Saved, not tested yet." Install `curl` in the sandbox and run the command again. If the sandbox's requests do not get the token, the command ends with "Saved, not tested yet." and nothing is claimed.
