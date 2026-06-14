# HackerOne MCP

Use this guide to operate the local HackerOne MCP wrapper and server.

## Wrapper commands

The operator wrapper mirrors the GitHub MCP wrapper shape:

```bash
hackerone-mcp setup
hackerone-mcp context --repo owner/repo --target-kind web_platform --goal 'target scouting'
hackerone-mcp list
hackerone-mcp schema
hackerone-mcp schema programs.resolve_from_repo
hackerone-mcp call auth.status
hackerone-mcp call programs.list pageSize=5 offersBounties=true
hackerone-mcp call programs.resolve_from_repo repo=vercel/next.js officialUrls='["https://hackerone.com/vercel-open-source"]'
hackerone-mcp doctor
```

The wrapper auto-writes context to:

- `state/vuln_pipeline/hackerone_mcp_context.md`

## Authentication

HackerOne Hacker API uses HTTP Basic Auth.

Important:

- username = API token identifier / API username
- password = API token value

Recommended environment variables:

```bash
export HACKERONE_API_USERNAME='your-hackerone-api-username'
export HACKERONE_API_TOKEN='your-hackerone-api-token'
```

The local server also reads fallback credentials from:

- `state/vuln_pipeline/config.json`

## Local MCP server entry

The local stdio server is:

- `tools/mcp/hackerone_mcp_server.py`

Typical MCP config entry:

```json
{
  "mcpServers": {
    "hackerone": {
      "command": "python3",
      "args": ["/path/to/VulnPilot/tools/mcp/hackerone_mcp_server.py"]
    }
  }
}
```

`hackerone-mcp setup` can patch:

- `~/.cursor/mcp.json`
- `~/.mcporter/mcporter.json`
- `~/.openclaw/openclaw.json`

## Tool families

### auth

- `auth.status`
- `auth.validate`

### programs

- `programs.list`
- `programs.get`
- `programs.search`
- `programs.resolve_from_repo`
- `programs.score_for_targeting`

### scopes + weaknesses

- `scopes.list`
- `scopes.exclusions`
- `scopes.summary`
- `weaknesses.list`

### hacktivity

- `hacktivity.list`
- `hacktivity.by_program`
- `hacktivity.summary`

### reports

- `reports.list`
- `reports.get`
- `reports.search`
- `reports.timeline`

### payments

- `payments.balance`
- `payments.earnings`
- `payments.payouts`
- `payments.summary`

### report intents

- `report_intents.list`
- `report_intents.get`
- `report_intents.create`
- `report_intents.update`
- `report_intents.delete`
- `report_intents.submit`

### report intent attachments

- `report_intent_attachments.list`
- `report_intent_attachments.upload`
- `report_intent_attachments.delete`

### raw

- `raw.get`
- `raw.request`
- `raw.schema`

`raw.request` is the universal escape hatch:

- supports `params`
- supports `jsonBody`
- supports `formFields`
- supports `filePaths` for multipart upload flows

## Example calls

### Confirm whether a repo maps to a real HackerOne program

```bash
hackerone-mcp call programs.resolve_from_repo \
  repo=vercel/next.js \
  officialUrls='["https://hackerone.com/vercel-open-source"]'
```

### Inspect scope before auditing a target

```bash
hackerone-mcp call scopes.summary handle=gitlab
hackerone-mcp call weaknesses.list handle=gitlab pageSize=20
```

### Check public activity signal

```bash
hackerone-mcp call hacktivity.summary handle=gitlab
```

### Review your reports and drafts

```bash
hackerone-mcp call reports.list pageSize=10
hackerone-mcp call reports.get reportId=3652786
hackerone-mcp call report_intents.list pageSize=10
hackerone-mcp call report_intents.get reportIntentId=92234
```

### Inspect reward / payout state

```bash
hackerone-mcp call payments.balance
hackerone-mcp call payments.summary
```

### Upload draft attachments

```bash
hackerone-mcp call report_intent_attachments.upload \
  reportIntentId=92234 \
  filePaths='["/tmp/poc.txt","/tmp/screenshot.png"]'
```

## Error handling

The wrapper normalizes common failures.

### Invalid credentials

```json
{
  "ok": false,
  "error": {
    "type": "auth_error",
    "status": 401,
    "message": "HackerOne API HTTP 401",
    "hint": "Check HackerOne API identifier/username and token value"
  }
}
```

### Program not found

```json
{
  "ok": false,
  "error": {
    "type": "not_found",
    "status": 404,
    "message": "HackerOne API HTTP 404",
    "hint": "Check the handle/id/path, or use search/resolve tools to discover the right resource"
  }
}
```

### Permission mismatch

```json
{
  "ok": false,
  "error": {
    "type": "permission_error",
    "status": 403,
    "message": "HackerOne API HTTP 403"
  }
}
```

## Operational guidance

- GitHub MCP and HackerOne MCP are peer evidence sources for target scouting.
- Do not assume GitHub-first or HackerOne-first ordering in prompts.
- Use GitHub for repo vitality and official-doc evidence.
- Use HackerOne for route confirmation, scope, weakness catalog, hacktivity, and draft/report state.
- Final target selection should combine both sides rather than letting one side unilaterally dominate the decision.
