# HackerOne MCP Tool Suite Design

## 1. Objective

Build a real MCP server named `hackerone` that wraps the HackerOne Hacker API as a structured, discoverable, tool-based interface.

Implementation status note:

- The local implementation now exposes `payments.*`, `report_intents.*`, and `report_intent_attachments.*` directly.
- Older conceptual `bounties.*` / `earnings.*` wording in this design should be read as covered by `payments.*` in the live code.
- GitHub MCP and HackerOne MCP are now treated as peer evidence sources in target scouting; no fixed tool order should be implied by this document.

This MCP layer should satisfy four goals:

1. **REST parity where needed**: expose HackerOne resources without forcing users back to raw HTTP.
2. **Agent usability**: use stable tool names, explicit schemas, and normalized outputs.
3. **Security workflow support**: support target scouting, program confirmation, scope inspection, exclusions review, hacktivity analysis, report management, and submission readiness.
4. **Operational clarity**: make auth, pagination, rate limits, and permission failures easy to understand.

---

## 2. Non-goals

Do not design this as:

- a vague “search everything” tool
- a thin generic HTTP proxy to HackerOne
- a target-scout-only helper
- a submission-only workflow wrapper that hides underlying resources

The MCP should be a reusable HackerOne capability layer.

---

## 3. Transport + auth model

### 3.1 Transport

Recommended implementation:

- MCP server name: `hackerone`
- Transport: stdio first for local use; optional HTTP deployment later
- Language: Python or TypeScript are both fine
- Config keys:
  - `HACKERONE_API_USERNAME`
  - `HACKERONE_API_TOKEN`

### 3.2 Authentication

HackerOne Hacker API uses HTTP Basic Auth:

- username slot = **API token identifier / API username**
- password slot = **API token value**

The MCP must describe this clearly in tool metadata and docs.

### 3.3 Auth helper tools

#### `auth.status`

Purpose:
- verify whether credentials are present and usable

Input:
- none

Output:
```json
{
  "ok": true,
  "authenticated": true,
  "username": "your-hackerone-api-username",
  "api_base": "https://api.hackerone.com/v1/hackers",
  "capabilities": {
    "programs_read": true,
    "reports_read": true,
    "reports_write": false
  }
}
```

#### `auth.validate`

Purpose:
- perform a live validation call and surface any 401/403 clearly

Input:
```json
{
  "lightweight": true
}
```

Behavior:
- call a low-cost endpoint such as `/programs?page[size]=1`

Output:
```json
{
  "ok": true,
  "validated": true,
  "endpoint": "/programs",
  "latency_ms": 410
}
```

---

## 4. Tool families

# 4.1 programs.*

These are the core discovery tools.

## `programs.list`

Purpose:
- list accessible programs for the authenticated hacker

Input:
```json
{
  "page": 1,
  "pageSize": 25,
  "query": "optional free-text query",
  "state": "optional",
  "offersBounties": true,
  "openScope": true
}
```

Output:
```json
{
  "ok": true,
  "items": [
    {
      "handle": "gitlab",
      "name": "GitLab",
      "url": "https://hackerone.com/gitlab",
      "offers_bounties": true,
      "open_scope": true,
      "state": "public_mode",
      "submission_state": "open"
    }
  ],
  "page": {
    "number": 1,
    "size": 25,
    "next": 2,
    "hasMore": true
  },
  "raw": {
    "returned": 25
  }
}
```

## `programs.get`

Purpose:
- fetch one program by handle

Input:
```json
{
  "handle": "gitlab"
}
```

Output:
```json
{
  "ok": true,
  "program": {
    "handle": "gitlab",
    "name": "GitLab",
    "url": "https://hackerone.com/gitlab",
    "currency": "usd",
    "offers_bounties": true,
    "open_scope": true,
    "state": "public_mode",
    "submission_state": "open",
    "policy_markdown": "...",
    "policy_excerpt": "# Rewards ..."
  },
  "raw": {}
}
```

## `programs.search`

Purpose:
- free-text search across accessible programs

Input:
```json
{
  "query": "wordpress",
  "page": 1,
  "pageSize": 20
}
```

Behavior:
- server may implement locally by filtering `programs.list`
- if API later supports richer search, swap implementation without breaking schema

## `programs.resolve_from_repo`

Purpose:
- map `owner/repo` or project keywords to likely HackerOne programs

Input:
```json
{
  "repo": "vercel/next.js",
  "securityPolicyUrl": "https://github.com/vercel/next.js/security/policy",
  "officialUrls": [
    "https://hackerone.com/vercel-open-source",
    "https://vercel.com/security"
  ],
  "candidateHandles": ["vercel-open-source", "vercel", "nextjs"]
}
```

Output:
```json
{
  "ok": true,
  "match": {
    "handle": "vercel-open-source",
    "confidence": 0.97,
    "reasons": [
      "official URL mentions hackerone.com/vercel-open-source",
      "program exists via API",
      "program scope/policy matches repo family"
    ]
  },
  "alternatives": [
    {
      "handle": "vercel",
      "confidence": 0.41
    }
  ]
}
```

## `programs.score_for_targeting`

Purpose:
- score a confirmed program for target selection

Input:
```json
{
  "handle": "gitlab"
}
```

Output:
```json
{
  "ok": true,
  "handle": "gitlab",
  "score": 84,
  "factors": {
    "offers_bounties": 25,
    "eligible_scope_count": 20,
    "hacktivity_activity": 14,
    "critical_public_count": 12,
    "open_scope": 10,
    "submission_state": 3
  },
  "summary": "high-value active program with broad scope and visible historical signal"
}
```

---

# 4.2 scopes.*

## `scopes.list`

Purpose:
- list structured scopes for a program

Input:
```json
{
  "handle": "gitlab",
  "page": 1,
  "pageSize": 100,
  "eligibleForBounty": null,
  "eligibleForSubmission": null,
  "assetType": null
}
```

Output:
```json
{
  "ok": true,
  "items": [
    {
      "id": "12345",
      "asset_identifier": "gitlab.com",
      "asset_type": "URL",
      "instruction": "...",
      "eligible_for_bounty": true,
      "eligible_for_submission": true,
      "max_severity": "critical"
    }
  ]
}
```

## `scopes.get`

Purpose:
- fetch one structured scope entry by id

## `scopes.exclusions`

Purpose:
- list scope exclusions / reward exclusions for a program

Input:
```json
{
  "handle": "gitlab",
  "page": 1,
  "pageSize": 100
}
```

Output:
```json
{
  "ok": true,
  "items": [
    {
      "id": "exc_1",
      "category": "ineligible_finding",
      "title": "Missing SPF",
      "description": "..."
    }
  ]
}
```

## `scopes.summary`

Purpose:
- provide a compact scope summary for agents

Output fields:
- total scope count
- eligible-for-bounty count
- eligible-for-submission count
- distinct asset types
- exclusion count
- top scope identifiers

---

# 4.3 hacktivity.*

## `hacktivity.list`

Purpose:
- list public hacktivity items

Input:
```json
{
  "queryString": "team:gitlab",
  "page": 1,
  "pageSize": 25
}
```

Output:
```json
{
  "ok": true,
  "items": [
    {
      "id": 689314,
      "title": "Project Template functionality can be used...",
      "program_handle": "gitlab",
      "severity_rating": "critical",
      "cwe": "Privilege Escalation",
      "total_awarded_amount": 12000,
      "url": "https://hackerone.com/reports/689314",
      "submitted_at": "2019-09-06T05:40:41.068Z",
      "disclosed_at": "2019-11-27T10:02:44.156Z"
    }
  ]
}
```

## `hacktivity.by_program`

Purpose:
- convenience wrapper around `hacktivity.list`

Input:
```json
{
  "handle": "gitlab",
  "page": 1,
  "pageSize": 25,
  "severity": ["high", "critical"]
}
```

## `hacktivity.summary`

Purpose:
- summarize public activity signal

Output:
- disclosed count in returned window
- severity distribution
- total awards summary
- latest disclosed timestamps

---

# 4.4 reports.*

These tools depend on account permissions and must surface permission failures cleanly.

## `reports.list`

Purpose:
- list current user reports

Input:
```json
{
  "state": null,
  "programHandle": null,
  "page": 1,
  "pageSize": 25
}
```

## `reports.get`

Purpose:
- fetch one report by id

Input:
```json
{
  "reportId": "129329"
}
```

## `reports.search`

Purpose:
- local filtering helper over accessible reports

## `reports.timeline`

Purpose:
- normalize report activities for agent consumption

Output should include:
- created_at
- triaged_at
- closed_at
- bounty_awarded_at
- last_activity_at
- reporter/program latest activity

## `reports.create_draft`

Purpose:
- create a local draft object only, not remote submission

Why:
- agents often need a structured pre-submit stage

Input:
```json
{
  "handle": "gitlab",
  "title": "Improper authorization in ...",
  "severity": "high",
  "summary": "...",
  "asset": "https://gitlab.example",
  "weakness": "CWE-639"
}
```

Output:
```json
{
  "ok": true,
  "draft": {
    "program_handle": "gitlab",
    "title": "Improper authorization in ...",
    "ready": false,
    "missing": ["vulnerability_information", "impact"]
  }
}
```

## `reports.submit`

Purpose:
- optional write tool to submit a report if the API and account permission support it

Requirement:
- mark as **write** capability in tool metadata
- allow explicit opt-in deployment only

If submit is not supported or not stable enough, omit initially and keep `reports.create_draft` + `reports.validate_submission`.

## `reports.validate_submission`

Purpose:
- validate a would-be report locally against required fields and program scope rules

---

# 4.5 bounties.*

## `bounties.list`

Purpose:
- list bounties visible to the current user

## `bounties.get`

Purpose:
- fetch one bounty if API allows it

## `bounties.summary`

Purpose:
- summarize bounty history by program / severity / timeframe

---

# 4.6 earnings.*

## `earnings.list`

Purpose:
- list earnings records if exposed by Hacker API for hackers

## `earnings.summary`

Purpose:
- summarize total rewards over time

Input:
```json
{
  "groupBy": "month"
}
```

---

# 4.7 assets.* / enrichment.*

If the current Hacker API and token permissions support enrichment or asset submission workflows, expose them behind explicit tools.

Potential tools:
- `assets.enrichment.submit`
- `assets.submissions.bulk_create`
- `assets.submissions.list`

Mark these clearly as advanced / write operations.

---

## 5. Raw passthrough tools

To keep coverage broad, include controlled raw access tools.

### `raw.get`

Purpose:
- access a supported HackerOne GET endpoint not yet promoted to a first-class tool

Input:
```json
{
  "path": "/programs/gitlab",
  "params": {
    "page[size]": 10
  }
}
```

Constraints:
- allowlist only under `/v1/hackers/*`
- GET only
- redact secrets from logs

### `raw.schema`

Purpose:
- describe which raw paths are currently allowlisted

This helps future-proof coverage without forcing immediate first-class wrappers for every endpoint.

---

## 6. Output conventions

Every tool should return:

```json
{
  "ok": true,
  "tool": "programs.get",
  "version": "1",
  "data": {},
  "meta": {
    "page": null,
    "rate_limit": null,
    "source": "hackerone_hacker_api"
  }
}
```

Recommended practical shape:

- top-level `ok`
- top-level primary object(s): `program`, `items`, `report`, `summary`
- `meta.page`
- `meta.rate_limit`
- `meta.request`
- optional `raw`

### Rate limit metadata

If headers are available, expose:

```json
{
  "rate_limit": {
    "remaining": 597,
    "limit": 600,
    "reset_at": null
  }
}
```

---

## 7. Error model

Normalize errors into MCP-friendly results.

```json
{
  "ok": false,
  "error": {
    "type": "auth_error",
    "status": 401,
    "message": "Unauthorized",
    "hint": "Check HackerOne API identifier/username and token value"
  }
}
```

Recommended error types:
- `auth_error`
- `permission_error`
- `not_found`
- `rate_limited`
- `validation_error`
- `api_error`
- `transport_error`

### Mapping
- 400 -> `validation_error`
- 401 -> `auth_error`
- 403 -> `permission_error`
- 404 -> `not_found`
- 429 -> `rate_limited`
- 5xx -> `api_error`

---

## 8. Pagination conventions

All list tools should use the same interface:

Input:
- `page`
- `pageSize`

Output:
```json
{
  "meta": {
    "page": {
      "number": 1,
      "size": 25,
      "hasMore": true,
      "next": 2
    }
  }
}
```

Do not invent cursor style unless the API actually needs it.

---

## 9. Read vs write capability separation

Split tools into capability tiers.

### Tier A: safe read tools
- auth.status
- auth.validate
- programs.*
- scopes.*
- hacktivity.*
- reports.list/get/search
- bounties.list/get/summary
- earnings.*
- raw.get (GET only)

### Tier B: draft / local helper tools
- reports.create_draft
- reports.validate_submission
- programs.resolve_from_repo
- programs.score_for_targeting
- scopes.summary
- hacktivity.summary

### Tier C: write tools
- reports.submit
- assets.enrichment.submit
- asset submission / bulk create tools

Tier C should be disabled unless explicitly enabled in config.

---

## 10. Minimal viable release plan

### v0
- auth.status
- auth.validate
- programs.list
- programs.get
- programs.search
- programs.resolve_from_repo
- scopes.list
- scopes.exclusions
- scopes.summary
- hacktivity.list
- hacktivity.by_program
- hacktivity.summary
- raw.get

### v1
- reports.list
- reports.get
- reports.search
- reports.timeline
- reports.create_draft
- reports.validate_submission
- bounties.list
- bounties.summary
- earnings.summary

### v2
- write tools if safe and supported
- richer report submission helpers
- repo scoring / target scouting presets
- cached program index

---

## 11. Suggested MCP tool descriptions

### Example: `programs.get`

> Get a HackerOne program by handle. Use when you already know or suspect the program handle and need authoritative metadata, policy text, bounty/open-scope state, or submission status.

### Example: `programs.resolve_from_repo`

> Resolve a GitHub repository or product identity to the most likely HackerOne program handle using official URLs, candidate handles, and API verification. Use for target scouting and disclosure-route confirmation.

### Example: `scopes.exclusions`

> List a program’s published reward or scope exclusions. Use to reduce low-value target picks and pre-filter ineligible findings.

### Example: `reports.validate_submission`

> Validate a would-be HackerOne report draft against required fields and basic program fit before any submission attempt.

---

## 12. Implementation note for current workspace

Current workspace code in `tools/mcp/target_scout_runner.py` already contains useful logic for:
- auth credential resolution
- handle probing
- program fetch
- structured scope fetch
- exclusion fetch
- hacktivity fetch
- repo-to-program heuristics

When implementing the real MCP server, extract those pieces into a dedicated module such as:

- `tools/mcp/hackerone_api.py`
- `tools/mcp/hackerone_mcp_server.py`

Do not leave the long-term implementation embedded inside target scout.
