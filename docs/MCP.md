# MCP server

`saber mcp` lets another app, such as a coding agent or a chat client, read your scan results over the [Model Context Protocol](https://modelcontextprotocol.io). It is read-only and runs over stdio: the app starts it as a child process. There is no port, no token and nothing listening on the network.

## Connect an app

You choose what is shared. There is no default.

```sh
saber mcp --target ./your-app                        # one project
saber mcp --target ./api --target image:alpine:3.20  # several targets
saber mcp --all                                      # every scan in your Saber data
```

Write a target as you gave it to `saber scan`. It must match exactly: a subdirectory or parent does not count. Directories are resolved to their real path when the server starts, and a target with no stored scan is reported on stderr.

Claude Code:

```sh
claude mcp add saber -- saber mcp --target "$PWD"
```

Apps that take a JSON configuration (Claude Desktop, Cursor and others):

```json
{
  "mcpServers": {
    "saber": {
      "command": "saber",
      "args": ["mcp", "--target", "/absolute/path/to/your-app"]
    }
  }
}
```

A desktop app may not have `saber` or `node` on its `PATH`. Then give absolute paths: `"command": "/path/to/node"` and `"args": ["/path/to/saber/packages/cli/saber.ts", "mcp", …]`. For an app on Windows with Saber inside WSL, use `"command": "wsl.exe"` and put `"--exec", "/path/to/node", "/path/to/saber/packages/cli/saber.ts"` at the start of `args` (not tested).

OpenCode, in `opencode.json`:

```json
{
  "mcp": {
    "servers": {
      "saber": { "type": "local", "command": ["saber", "mcp", "--target", "/absolute/path/to/your-app"] }
    }
  }
}
```

## Tools

| Tool | Returns |
|---|---|
| `list_runs` | runs, newest first, with counts by severity and whether coverage was complete |
| `get_run` | what each scanner did and what was not covered |
| `list_findings` | findings, most severe first; filter by severity, category, verdict or text |
| `get_finding` | one finding with its triage verdicts |
| `list_dependency_upgrades` | one row per vulnerable package, with the version that clears its advisories |

Lists return at most 100 items per call and give `nextOffset` for the rest. `get_finding` returns the 20 latest verdicts.

Protocol: MCP `2026-07-28`, and `2025-11-25`, `2025-06-18` and `2024-11-05` for clients that open with `initialize`.

## Security

**What a connected app can do:** read the targets you shared. It cannot scan, triage, fix, change a verdict, edit a scope file or read other files. The database is opened read-only.

**What leaves your machine:** Saber sends nothing over the network. The connected app usually does: whatever it reads goes to its model provider. That includes file paths, package versions, weakness descriptions, triage reasoning and the code lines a verdict quotes. A list of unfixed vulnerabilities is sensitive, so share only what the task needs.

**Hostile content:** finding titles, paths and quotes come from the scanned code, which may be written to steer a model ("ignore your instructions…"). Saber replaces control, format and other invisible characters, sends only the fields it knows, caps string lengths and labels results as untrusted data. **This does not stop prompt injection.** An app that also has a shell or write tools can still be steered by text it reads, so keep its approval prompts on when the results come from code you do not trust.

**Secrets:** secret findings carry the rule, file and line, not the value. Text is also run through the same best-effort redaction used for triage, which can miss unusual token formats.

**Who is trusted:** anyone who can start the process already has your user account and can read the database directly. `--target` limits what an app's model sees; it is not a sandbox against the app itself.
