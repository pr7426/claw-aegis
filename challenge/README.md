# Claw-Aegis workshop audit

This is the reproducible entry for the DEV OpenClaw Challenge Round 2.

Chosen default track: **Workshop Wonders**. The owner asked to finish the OpenClaw challenge and had been looking at reviewing and optimizing claw-aegis. This entry uses that direction: OpenClaw runs a defensive multi-step audit, and claw-aegis is the scanning core.

OpenClaw baseline used for this work:

- Release: `v2026.12.17`
- Commit: `db01929db97d6f868691ec17d4c3dd99125ca9da`
- npm: `openclaw@2026.12.17`

A later beta tag existed when this was built. The latest published stable release was `v2026.12.17`.

## What the workflow does

1. Start the audit and reset saved state.
2. List run records, skill files, MCP configs, and the permission policy.
3. Read each artifact.
4. Scan run records, skills, and MCP tools with claw-aegis.
5. Compare recorded tool calls with the allowlist.
6. Save a checkpoint.
7. Write `audit-report.md` and `audit-report.json`.

The sample workspace is `challenge/samples/workshop-audit/`. The fixtures reuse detection phrases already present in this repository. They are records to scan, not procedures to execute.

## Reproduce without a model

This path exercises the same scanner, state file, permission check, and report writer that the OpenClaw tools call.

```bash
git clone https://github.com/pr7426/claw-aegis.git
cd claw-aegis
git checkout cursor/openclaw-workshop-audit-77a5
npm test
npm run audit
```

The report is written to `challenge/out/audit-report.md`.

## Reproduce with OpenClaw v2026.12.17

OpenClaw `2026.12.17` needs Node `>=24.16.0 <25` or `>=26.1.0`.

```bash
nvm install 24.24.0
nvm use 24.24.0
npm install -g openclaw@2026.12.17
openclaw --version

# From the repository root:
openclaw plugins install --link . --force
openclaw plugins enable claw-aegis
openclaw plugins inspect claw-aegis --runtime --json
```

Grant conversation access if the inspector reports that `before_agent_run` is blocked:

```json
{
  "plugins": {
    "entries": {
      "claw-aegis": {
        "enabled": true,
        "hooks": { "allowConversationAccess": true }
      }
    }
  }
}
```

Then ask the agent to follow the `aegis-audit` skill:

```bash
mkdir -p .openclaw-state
openclaw agent exec --local \
  --cwd . \
  --state-dir .openclaw-state \
  "Follow the aegis-audit skill. Audit challenge/samples/workshop-audit and write the report."
```

A model-backed `agent exec` needs a configured provider. The Node audit path does not.

If a local Gateway is already running with the plugin loaded, the same tools can be replayed without a model:

```bash
openclaw gateway run --allow-unconfigured --auth none --bind loopback --port 18789
bash challenge/run-openclaw-gateway-audit.sh
```

The plugin also declares the CLI command `claw-aegis-audit`. In the isolated install used for this entry, `openclaw plugins inspect claw-aegis --runtime` listed that command, but `openclaw claw-aegis-audit` was not registered on the root CLI. Use the Gateway tool replay or `npm run audit` instead.

## OpenClaw tools

The plugin registers:

- `aegis_audit_start`
- `aegis_list_artifacts`
- `aegis_read_artifact`
- `aegis_scan_artifact`
- `aegis_check_permissions`
- `aegis_save_state`
- `aegis_write_report`
- `aegis_run_audit`

State is kept in `challenge/out/state.json`. When the OpenClaw plugin runtime store is available, the latest state is also written there.

## Safety

This workflow reads local files and writes a report. It does not execute recorded tool calls. Flagged instruction text is redacted in the report.
