# keylatch connection add

Find the provider template or catalog app to connect.

```bash
keylatch connection add [query] [--category <name>] [--limit <n>] [--json]
```

It searches the provider templates and the [app catalog](../custom-secrets.md#app-catalog)
by id, name, alias and category. Matching ignores case and punctuation, accepts
prefixes and substrings, and tolerates a small typo (`stirpe` finds `stripe`).
Results are ranked: an exact id or name first, then a prefix, an alias, a
substring and last a typo. At the same rank a provider template comes before a
catalog app, then the lower id.

```text
$ keylatch connection add groq
ID    NAME  CATEGORY  KIND
groq  Groq  ai        catalog
```

| Column | Meaning |
|--------|---------|
| `ID` | What to give `keylatch connection add`. |
| `NAME` | Display name. |
| `CATEGORY` | The group the entry is listed under. |
| `KIND` | `template` for a provider template; `catalog` for a catalog app whose hosts and header were checked against the vendor's documentation; `catalog (unverified)` when they were not. |

| Flag | Meaning |
|------|---------|
| `--category <name>` | Only this category. With no query it lists the category by id. |
| `--limit <n>` | Show at most `n` results; default 20, `0` shows all. When more match, the last line says `N more, refine the query`. |
| `--json` | Print `{"query", "total", "hits": [{"id", "name", "category", "kind", "verified"}]}`. |

`category:<name>` inside the query works like `--category`: `keylatch connection add category:email`.
With no query and no category, `search` lists the category names.

Connect a result with `keylatch connection add <id>`. For a catalog app, `connect` shows the
hosts and injection rule and, for an unverified entry, asks before storing a key.
`search` reads no secret and works in an agent session.
