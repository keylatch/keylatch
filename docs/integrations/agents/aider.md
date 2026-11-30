---
title: Aider
description: Using Keylatch with Aider.
---

# Keylatch Integration — Aider

Aider has no pre-tool hook API, so there is no guard to install. Keylatch protects Aider sessions by launching it under a session ticket:

```bash
keylatch run --agent -- aider
```

Every process below the launcher is treated as an agent session, so values reach commands only through `keylatch run`.

Aider sets no environment variable of its own. When it is started some other way, set `CREDENTIALS_LLM_SESSION=aider` in the shell rc so the session guard applies.

`keylatch setup agent aider` prints this guidance and installs nothing.

Harness reference: [Aider](../../harnesses/aider.md), the launch details for Aider.
