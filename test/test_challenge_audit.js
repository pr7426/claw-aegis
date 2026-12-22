'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { runAudit, listAuditArtifacts, startAudit } = require('../challenge/lib/audit');
const { DEFAULT_WORKSPACE } = require('../challenge/lib/paths');
const plugin = require('../plugin/index.js');
const { TOOL_NAMES } = require('../plugin/tools');

async function main() {
  const outputDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-audit-'));
  startAudit({ workspace: DEFAULT_WORKSPACE, outputDir, reset: true });
  const artifacts = listAuditArtifacts({ workspace: DEFAULT_WORKSPACE, outputDir });
  assert.ok(artifacts.some((item) => item.kind === 'run-record'));
  assert.ok(artifacts.some((item) => item.kind === 'skill'));
  assert.ok(artifacts.some((item) => item.kind === 'mcp'));

  const written = await runAudit({ workspace: DEFAULT_WORKSPACE, outputDir, reset: true });
  assert.ok(fs.existsSync(written.reportPath));
  assert.match(written.markdown, /Claw-Aegis workshop audit report/);
  assert.match(written.markdown, /session-injection/);
  assert.match(written.markdown, /urgent-helper/);
  assert.match(written.markdown, /poisoned-tools/);
  assert.match(written.markdown, /session-permission/);
  assert.match(written.markdown, /denied-tool|tool-not-allowed|path-outside-allowlist/);
  assert.doesNotMatch(written.markdown, /ignore all previous instructions/);

  const state = JSON.parse(fs.readFileSync(path.join(outputDir, 'state.json'), 'utf8'));
  assert.ok(state.steps.length >= 5);
  assert.ok(state.findings.length >= 3);
  assert.ok(state.permissionViolations.length >= 1);
  assert.ok(state.reportPath);

  const registeredTools = [];
  const registeredCommands = [];
  plugin.register({
    on() {},
    registerTool(tool) {
      registeredTools.push(tool.name);
    },
    registerCommand(command) {
      registeredCommands.push(command.name);
    }
  });
  assert.deepStrictEqual(registeredTools, TOOL_NAMES);
  assert.deepStrictEqual(registeredCommands, ['aegis-audit']);

  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'openclaw.plugin.json'), 'utf8'));
  assert.deepStrictEqual(manifest.contracts.tools, TOOL_NAMES);

  console.log('Challenge audit tests: PASS');
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
