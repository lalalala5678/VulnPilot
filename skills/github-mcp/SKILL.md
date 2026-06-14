---
name: github-mcp
description: Configure and use the GitHub MCP server via remote HTTP or local Docker, including Cursor/global mcp.json, mcporter config, OpenClaw ACPX MCP injection, and GitHub-target scouting helpers. Use when setting up GitHub MCP, switching between read-only/read-write, validating GitHub MCP connectivity, summarizing repositories, or running GitHub-based target discovery/scoring.
---

# github-mcp

Use this skill to install, validate, and practically use GitHub MCP.

## Primary commands

Use the wrapper:

```bash
github-mcp setup --readonly
github-mcp context --repo owner/repo --target-kind web_platform --goal 'repository security target scouting'
github-mcp list
github-mcp schema
github-mcp repo-summary owner/repo
github-mcp repo-check owner/repo
github-mcp scout-search 'topic:security stars:>5000 archived:false' --per-page 10
```

Wrapper path:

- `~/.local/bin/github-mcp`
- source: `bin/github-mcp`

## Context first

Before using GitHub MCP for target selection or repo intelligence, materialize explicit context.

Read `references/context.md` and use either:

- `github-mcp context ...`
- or environment variables:
  - `GITHUB_MCP_GOAL`
  - `GITHUB_MCP_REPO`
  - `GITHUB_MCP_TARGET_KIND`
  - `GITHUB_MCP_NOTES`

The wrapper auto-writes:

- `state/vuln_pipeline/github_mcp_context.md`

## What the wrapper does

- `setup`: write GitHub MCP config for mcporter and Cursor
- `context`: emit the current task/environment/pipeline context
- `list`: list available GitHub MCP tools
- `schema`: inspect tool schema/docs
- `repo-summary`: fetch repo metadata, releases, contributors estimate, security/advisory URLs
- `repo-check`: same as summary plus a lightweight score/reason set for target screening
- `scout-search`: search repositories via GitHub MCP and score the top results

## Implementation files

- `tools/mcp/setup_github_mcp.py`
- `tools/mcp/github_mcp_enhanced.py`
- `tools/mcp/github_mcp_context.py`
- `bin/github-mcp`

## Configuration files

- `~/.mcporter/mcporter.json`
- `~/.cursor/mcp.json`
- `~/.openclaw/openclaw.json` (`plugins.entries.acpx.config.mcpServers.github`)

## Mode selection

Prefer **remote** mode first:
- `https://api.githubcopilot.com/mcp/`
- readonly: `https://api.githubcopilot.com/mcp/readonly`

Use **docker** only if remote mode is unsuitable.

Do not use the deprecated npm package `@modelcontextprotocol/server-github`.

## Validation

Run:

```bash
github-mcp doctor
github-mcp list
```

If Cursor is installed, restart Cursor after editing `~/.cursor/mcp.json`.
If OpenClaw ACPX config changes, restart gateway before expecting new ACPX sessions to see MCP servers.
