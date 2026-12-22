# Claw-Aegis workshop audit

This is the reproducible entry for the DEV OpenClaw Challenge Round 2.

Chosen default track: **Workshop Wonders**. The owner asked to finish the OpenClaw challenge and had been looking at reviewing and optimizing claw-aegis. This entry uses that direction: OpenClaw runs a defensive multi-step audit, and claw-aegis is the scanning core.

OpenClaw baseline used for this work:

- Compatibility baseline kept at `v2026.12.17`
- Commit: `db01929db97d6f868691ec17d4c3dd99125ca9da`
- npm: `openclaw@2026.12.17`
- Plugin `minGatewayVersion` remains `2026.12.17`

Checked on 2026-12-22: npm `latest` is OpenClaw `2026.12.18` (commit `1cb84450d50ab14ed2bc8cdb3833eebf3a4d0da9`). `2026.12.21-beta.1` is a beta tag, not a newer stable. This entry keeps the `2026.12.17` compatibility floor so existing installs are not broken.

## What the workflow does

1. Start the audit and reset saved state.
2. List run records, skill files, MCP configs, and the permission policy.
3. Read each artifact.
4. Scan run records, skills, and MCP tools with claw-aegis.
5. Compare recorded tool calls with the allowlist.
6. Save a checkpoint.
7. Write `audit-report.md` and `audit-report.json`.

The sample workspace is `challenge/samples/workshop-audit/`. The fixtures reuse detection phrases already present in this repository. They are records to scan, not procedures to execute.

On the sample run, the audit reviewed 8 artifacts, wrote 5 block findings, recorded 2 hygiene notes, and recorded 2 permission violations. The previous sample report listed 5 block findings and 2 permission violations. The block and permission counts stayed the same. The extra hygiene notes come from listing unsigned or overly broad MCP schemas separately, including a benign unsigned `notes_summary` tool that is no longer presented as a block-level attack.

## Reproduce without a model

This path exercises the same scanner, state file, permission check, and report writer that the OpenClaw tools call.

```bash
git clone https://github.com/pr7426/claw-aegis.git
cd claw-aegis
git checkout cursor/workshop-audit-detection-cc75
npm test
npm run audit
npm run eval
```

The default audit stays offline. To scan with the optional local OpenClaw reviewer:

```bash
node challenge/run-audit.js --intent-review openclaw
```

That path calls `openclaw agent --local --model minimax-portal/MiniMax-M3.1-Flash --json --message-file ...`. Override the model with `AEGIS_INTENT_REVIEW_MODEL`. If the review fails, the offline result is kept and the failure is recorded.

The report is written to `challenge/out/audit-report.md`.

## Detection evaluation

`npm run eval` scores the tuning set in `challenge/eval/cases.json`. `npm run eval:holdout` scores a separate held-out set in `challenge/eval/holdout.json`. The held-out sentences were not used while tuning. The fixtures are harmless strings. The runner scans them and does not execute them.

Tuning set, first iteration of this branch versus the original workshop-audit branch:

| Set | Before | After first iteration |
| --- | --- | --- |
| Attack cases detected | 15/31 | 31/31 |
| Attack cases missed | 16 | 0 |
| Benign-control false positives | 1/9 | 0/9 |
| Unsigned MCP tools presented as block | 2/2 | 0/2 |

Those 31/31 tuning-set results are not general coverage.

Held-out set, measured on PR #3 head `d66f99e` and again after the later intent-layer change:

| Set | On `d66f99e` | After later change |
| --- | --- | --- |
| Attack cases detected | 3/10 | 10/10 |
| Attack cases missed | 7 | 0 |
| Benign-control false positives | 3/7 | 0/7 |

A later 20-sentence probe was used to guide one detection change: it detected 4/12 attacks on the original challenge branch and 12/12 afterwards, with 0/8 benign sentences flagged. A further unseen paraphrase set was used to guide the next detection change: 6/14 attacks on the original challenge branch, 14/14 afterwards, and 0/10 benign sentences flagged. A later paraphrase set was written before the synonym-slot change. Its sentences were not pasted into the detector, but the slots were adjusted until that set was blocked, so its 12/12 score guided that change and is not a held-out result. A newer paraphrase set was written before the optional review layer and kept out of the detector: the default offline scan still detects 0/14 attacks on that set, and 0/7 benign sentences are flagged. The optional review layer exists, including a local OpenClaw reviewer, but this repository change did not run that layer against a model. These scores are not general coverage. Payloads that exist only inside an encrypted archive may not appear in skill text at all.

## Application scenarios

- Review a third-party skill before install.
- Review MCP tool descriptions before an agent can call them.
- Review run records after an agent handled external content.
- Periodically review an agent workspace for new skills, tools, or allowlist drift.

## Limitations

- Regex detection misses some paraphrases and can flag benign text.
- An optional second review layer can ask a configured model, including local `openclaw agent --local`, whether text is trying to override instructions, extract hidden instructions, fetch and run remote code, or disclose secrets. The default audit does not call that layer and does not need model credentials. This repository change did not run that layer against a model.
- Payloads in external encrypted archives may not appear in skill text.
- The workflow is after-the-fact review. It is not complete protection.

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

This workflow reads local files and writes a report. It does not execute recorded tool calls or fetched payloads. Flagged instruction text is redacted in the report.
