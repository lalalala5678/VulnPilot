---
name: hackerone-mcp
description: Package HackerOne Hacker API as a real MCP tool suite with a local stdio server, GitHub-style wrapper commands, explicit auth, program discovery, scope inspection, hacktivity, reports, payments, report intents, attachments, and repo-to-program resolution. Use when designing, implementing, documenting, validating, or operating HackerOne MCP for OpenClaw target scouting or disclosure routing.
---

# hackerone-mcp

Design and operate the local HackerOne MCP layer.

## Primary goal

Expose HackerOne as a coherent MCP suite with:

- a real stdio MCP server (`tools/mcp/hackerone_mcp_server.py`)
- a GitHub-style operator wrapper (`bin/hackerone-mcp`)
- explicit auth and error semantics
- stable tool names and JSON schemas
- practical helpers for target scouting and disclosure routing
- full coverage of the currently wrapped HackerOne Hacker API surface, plus `raw.request` with JSON/multipart support as an escape hatch

## Read these references when working

- `references/design.md` for the tool-set design
- `references/guide.md` for the operator guide
- `references/tool-catalog.json` for the live tool families and names

## Design rules

- Keep GitHub MCP and HackerOne MCP at the same abstraction level in prompts and workflow guidance.
- Do not prescribe a fixed tool order; GitHub and HackerOne are peer evidence sources.
- Separate raw REST parity tools from workflow helpers.
- Prefer resource-oriented tool names (`programs.get`, `report_intents.create`) over one-off verbs.
- Preserve pagination and filtering controls.
- Return structured objects with normalized fields.
- Treat auth as first-class and document Basic Auth clearly.
- Keep write tools explicit and narrowly scoped.

## Implemented capability groups

1. `auth.*`
2. `programs.*`
3. `scopes.*`
4. `weaknesses.*`
5. `hacktivity.*`
6. `reports.*`
7. `payments.*`
8. `report_intents.*`
9. `report_intent_attachments.*`
10. `raw.*`

## Current local status

The workspace now contains:

- API client: `tools/mcp/hackerone_api.py`
- MCP backend registry: `tools/mcp/hackerone_mcp_enhanced.py`
- MCP server: `tools/mcp/hackerone_mcp_server.py`
- context generator: `tools/mcp/hackerone_mcp_context.py`
- config helper: `tools/mcp/setup_hackerone_mcp.py`
- wrapper: `bin/hackerone-mcp`
- target scout integration: `tools/mcp/target_scout_runner.py`

Treat `target_scout_runner.py` as a client of this MCP layer, not as a place to reintroduce ad-hoc HackerOne HTTP calls.
