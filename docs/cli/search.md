# Finding a provider or catalog app

Run `keylatch connection add` with no id, at a terminal, to search before you connect.

```bash
keylatch connection add
```

The picker searches the provider templates and the [app catalog](../custom-secrets.md#app-catalog)
by id, name, alias and category. Matching ignores case and punctuation, accepts
prefixes and substrings, and tolerates a small typo (`stirpe` finds `stripe`).
Results are ranked: an exact id or name first, then a prefix, an alias, a
substring and last a typo. At the same rank a provider template comes before a
catalog app, then the lower id.

Each result shows:

| Column | Meaning |
|--------|---------|
| `ID` | What to give `keylatch connection add`. |
| `NAME` | Display name. |
| `CATEGORY` | The group the entry is listed under. |
| `KIND` | `template` for a provider template; `catalog` for a catalog app whose hosts and header were checked against the vendor's documentation; `catalog (unverified)` when they were not. |

To list every provider template with its category and preferred runtime mode without
a terminal, run `keylatch help providers`.

Pick a result, or connect one directly with `keylatch connection add <id>`. For a catalog
app, `connection add` shows the hosts and injection rule and, for an unverified entry, asks
before storing a key. The picker reads no secret.
