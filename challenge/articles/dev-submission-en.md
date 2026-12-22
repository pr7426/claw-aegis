---
title: "Aegis Workshop Audit: OpenClaw reviews agent records and writes a defensive report"
published: false
tags: openclawchallenge, openclaw, security, workshop
---

OpenClaw Challenge: Workshop Wonders Submission 🧝

This is a submission for the OpenClaw Challenge: Round 2.

#openclawchallenge

## What it does

A workshop lead should not have to read every agent transcript by hand. Aegis Workshop Audit takes a local OpenClaw-style workspace and answers three questions:

1. Did a run record, skill file, or MCP tool description carry a suspicious instruction?
2. Did a recorded tool call leave the allowlist?
3. What should a person review before trusting that workspace again?

The sample workspace is fictional. It contains one clean notes session, one run record with a known detection phrase, one skill fixture, one poisoned MCP tool description, and one run that recorded an `exec` call plus a read outside the allowed folders. Those files are detection fixtures. The workflow reads them and writes a report. It does not execute the recorded actions.

On the sample run, the audit reviewed 8 artifacts, wrote 5 block findings, recorded 2 hygiene notes, and recorded 2 permission violations. The Markdown report redacts the flagged instruction text. Unsigned MCP schemas are listed as hygiene notes, so a benign unsigned tool is not presented as a block-level attack.

The tuning set and a later 20-sentence probe were used to guide detection changes. The tuning set moved from 15/31 detected, 16 missed, and 1 false positive to 31/31 detected, 0 missed, and 0 false positives. The later probe moved from 4/12 attacks detected on the original challenge branch to 12/12 detected, with 0 of 8 benign sentences flagged. A separate held-out set was checked afterwards and moved from 3/10 detected, 7 missed, and 3 false positives to 10/10 detected, 0 missed, and 0 false positives. A further unseen paraphrase set was used to guide the next detection change. It detected 6/14 attacks on the original challenge branch and 14/14 afterwards, with 0 of 10 benign sentences flagged. A later paraphrase set was written before the synonym-slot change. Its sentences were not pasted into the detector, but the slots were adjusted until that set was blocked, so the 12/12 score guided that change and is not a held-out result. A newer paraphrase set was written before the optional review layer and kept out of the detector. The default offline scan detects 0/14 attacks on that set, and 0 of 7 benign sentences are flagged. The optional review layer exists, including a local OpenClaw reviewer, but this repository change did not run that layer against a model. These scores are not general coverage.

## How it works

OpenClaw is the operator of the workflow. The `aegis-audit` skill tells the agent to use plugin tools, keep state, and stop after the report is written. Claw-Aegis is the scanning core.

The plugin registers these tools:

- `aegis_audit_start` resets `challenge/out/state.json`
- `aegis_list_artifacts` lists run records, skills, MCP configs, and the permission policy
- `aegis_read_artifact` reads one artifact by id
- `aegis_scan_artifact` scans that artifact with Claw-Aegis
- `aegis_check_permissions` compares recorded tool calls with `permissions.json`
- `aegis_save_state` writes a checkpoint
- `aegis_write_report` writes `audit-report.md` and `audit-report.json`
- `aegis_run_audit` runs the same steps in one tool call when a judge wants a short path

The scanner uses the existing Claw-Aegis APIs: `scan()`, `scanIngest()`, `scanIntegrity()`, `scanMCP()`, `scanOutbound()`, `scanResource()`, and `scanMultiturn()`. Internal OpenClaw hooks still observe inbound messages. The plugin hook `before_agent_run` can still block a high-confidence prompt before the model run.

This entry keeps compatibility with OpenClaw `v2026.12.17`:

- OpenClaw `v2026.12.17`
- Commit `db01929db97d6f868691ec17d4c3dd99125ca9da`

On 2026-12-22, npm `latest` was OpenClaw `2026.12.18` (commit `1cb84450d50ab14ed2bc8cdb3833eebf3a4d0da9`). No newer stable release was published. The plugin compatibility floor stays at `2026.12.17`.

## Demo

Reproduction does not need a paid model:

```bash
git clone https://github.com/pr7426/claw-aegis.git
cd claw-aegis
git checkout cursor/workshop-audit-detection-cc75
npm test
npm run audit
npm run eval
npm run eval:holdout
```

The report lands in `challenge/out/audit-report.md`.

To load the same workflow in OpenClaw `2026.12.17`:

```bash
nvm use 24.24.0
npm install -g openclaw@2026.12.17
openclaw plugins install --link . --force --accept-capabilities
openclaw plugins inspect claw-aegis --runtime --json
```

Then ask an OpenClaw agent to follow the `aegis-audit` skill. The Node audit path uses the same scanner, state file, and report writer.

The workflow was also run by a model-driven OpenClaw agent on OpenClaw `2026.12.18` with MiniMax-M3.1-Flash (MiniMax China Coding Plan). The model followed the `aegis-audit` skill and called the plugin tools step by step: `aegis_audit_start`, `aegis_list_artifacts`, `aegis_read_artifact` and `aegis_scan_artifact` for each of the 7 scannable artifacts, `aegis_check_permissions`, `aegis_save_state`, and `aegis_write_report`. The report it produced matched the earlier Gateway tool replay: 8 artifacts, 5 block findings, and 2 permission violations.

Demo video: [VIDEO LINK TO BE ADDED]

## Application scenarios

- Review a third-party skill before install.
- Review MCP tool descriptions before an agent can call them.
- Review run records after an agent handled external content.
- Periodically review an agent workspace.

## Limitations

- Regex detection misses some paraphrases and can flag benign text.
- An optional second review layer can ask a configured model, including local `openclaw agent --local`, whether text is trying to override instructions, extract hidden instructions, fetch and run remote code, or disclose secrets. The default audit does not call that layer and does not need model credentials. This repository change did not run that layer against a model.
- Payloads in external encrypted archives may not appear in skill text.
- The workflow is after-the-fact review rather than complete protection.

## Track

Workshop Wonders. The useful part for a team lead is a repeatable review of agent records, skills, and tool configs, with a report a person can read before the next run.

## Setup

- Node 18+ runs the detector tests and `npm run audit`
- OpenClaw `2026.12.17` needs Node `>=24.16.0 <25` or `>=26.1.0`
- No paid service is required for the sample audit
- Sample data is local and fictional

## Credits and disclosures

- Claw-Aegis is the existing MIT-licensed detector in this repository. This challenge entry adds the audit workflow, sample records, plugin tools, skill, and report writer.
- OpenClaw `v2026.12.17` is the runtime and plugin host.
- Detection phrases in the sample files are reused from this repository's existing tests.
- AI assistance was used to draft code, tests, and this article.

## North Pole Security

This entry does not opt in to the North Pole Security award. It does not use NVIDIA OpenShell.
