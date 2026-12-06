# Demo recording script

A two-minute screen recording of a first run on a clean machine. Every command is
in [docs/cli-reference.md](../docs/cli-reference.md). Use a throwaway key from a
test account, never a real one, and rehearse once so the timings hold. Record
the terminal at a large font size; type the commands, do not paste them.

Keep the key off the screen: the connect step reads it at a hidden prompt, so
nothing is echoed.

| Time | Scene | What you do and say |
|------|-------|---------------------|
| 0:00 | Title | Say: "Keylatch keeps your API keys out of your agent's reach. 0.1.0 is a public testing release." |
| 0:08 | Install | `brew install keylatch/tap/keylatch` (Windows: `scoop bucket add keylatch https://github.com/keylatch/scoop`, then `scoop install keylatch/keylatch`). Then `keylatch --version`. |
| 0:25 | Setup | `keylatch setup`. Choose the OS keychain as the vault. Say what each of the six steps is as it appears. |
| 0:45 | Broker | At the broker step accept the install; sudo asks for your password (type it off camera or cut the frame). Say: "The broker moves the keys out of my account, so a process running as me cannot read them." Show `keylatch doctor`. |
| 1:00 | Connect a provider | At the connect step pick `openai`, then type the key at the hidden prompt. Setup makes one test call. Without the guided flow: `keylatch connection add openai`. |
| 1:15 | Allow | `keylatch policy allow openai --as host --runtime gateway`; confirm at the prompt. Say: "Allowing a command is a human decision, at a terminal." |
| 1:25 | Gateway mode | `keylatch run openai --runtime gateway -- python script.py`. Show that the script sees a base URL and a session token, not the key. |
| 1:45 | Placeholder mode | `keylatch run openai --runtime placeholder -- python script.py`. Show that the command holds a placeholder that Keylatch swaps toward the provider's own hosts. |
| 1:55 | Agent | `keylatch run --agent claude-code`. Say: "Every process the agent starts is classified as an agent." |
| 2:00 | End | Say: "Known limitations are on the docs site. Report problems on GitHub Issues." |

## Before you record

- `script.py` is any short script that calls the provider through its SDK; keep it on screen for a few seconds.
- Run `keylatch broker uninstall --purge --yes` (with sudo, or in an elevated prompt on Windows) and remove the connection afterwards so the next take starts clean.
- Check the final video for the key, the account name and your password prompt.
