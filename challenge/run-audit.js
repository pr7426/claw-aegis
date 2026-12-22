#!/usr/bin/env node
'use strict';

const { runAudit, OPENCLAW_VERSION, OPENCLAW_COMMIT } = require('./lib/audit');
const { DEFAULT_OUTPUT, DEFAULT_WORKSPACE } = require('./lib/paths');

function parseArgs(argv) {
  const options = {
    workspace: DEFAULT_WORKSPACE,
    outputDir: DEFAULT_OUTPUT
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--workspace') options.workspace = argv[++i];
    else if (arg === '--out') options.outputDir = argv[++i];
    else if (arg === '--intent-review') options.intentReview = argv[++i] || 'openclaw';
    else if (arg === '--help' || arg === '-h') options.help = true;
  }
  return options;
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    console.log('Usage: node challenge/run-audit.js [--workspace DIR] [--out DIR] [--intent-review openclaw]');
    return;
  }

  const result = await runAudit(options);
  console.log('Claw-Aegis workshop audit');
  console.log(`OpenClaw baseline: ${OPENCLAW_VERSION} (${OPENCLAW_COMMIT})`);
  console.log(`Report: ${result.reportPath}`);
  console.log('');
  console.log(result.markdown);
}

main().catch((error) => {
  console.error(error.stack || error.message);
  process.exitCode = 1;
});
