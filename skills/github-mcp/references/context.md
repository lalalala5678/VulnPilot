# Context contract for GitHub MCP usage

Before using GitHub MCP for target scouting or repo intelligence, provide explicit context when possible:

- goal
- repo
- target_kind
- notes
- current pipeline run/stage
- workspace/cwd

Preferred path:

```bash
github-mcp context --repo owner/repo --target-kind web_platform --goal 'repository security target scouting' --format markdown
```

Or use environment variables so wrapper subcommands auto-capture them:

```bash
export GITHUB_MCP_GOAL='repository security target scouting'
export GITHUB_MCP_REPO='mastodon/mastodon'
export GITHUB_MCP_TARGET_KIND='web_platform'
export GITHUB_MCP_NOTES='focus on disclosure path, activity, and repo scale'
```

The wrapper writes a materialized context file to:

- `state/vuln_pipeline/github_mcp_context.md`

Use this file as the operator-readable contract for what the MCP calls are trying to achieve.
