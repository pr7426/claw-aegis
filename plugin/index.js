/**
 * Claw-Aegis OpenClaw plugin.
 *
 * OpenClaw v2026.12.17 still blocks a model run through the typed plugin hook
 * before_agent_run. Internal HOOK.md handlers remain observers.
 * This entry does not import the OpenClaw SDK so the detector package
 * stays dependency-free. OpenClaw accepts a default object with register(api).
 */

const path = require('path');
const Detector = require('../detector');
const { createTools } = require('./tools');
const { runAudit } = require('../challenge/lib/audit');
const { DEFAULT_OUTPUT, DEFAULT_WORKSPACE } = require('../challenge/lib/paths');

function blockMessage(result) {
  const threats = (result.threats || [])
    .map(t => t.type || t.category || t.id)
    .filter(Boolean)
    .slice(0, 5)
    .join(', ');
  return threats
    ? `Claw-Aegis blocked this input (${threats}).`
    : 'Claw-Aegis blocked this input.';
}

function shouldBlock(result) {
  return Boolean(result && !result.safe && (result.action === 'block' || (result.confidence || 0) >= 0.7));
}

function registerTools(api) {
  if (typeof api.registerTool !== 'function') return;
  for (const tool of createTools(api)) {
    api.registerTool(tool, {
      name: tool.name,
      promptGuidance: 'Use the aegis_* tools to audit run records, skills, and MCP configs, then write the report.'
    });
  }
}

function registerCommands(api) {
  if (typeof api.registerCommand !== 'function') return;
  api.registerCommand({
    name: 'aegis-audit',
    description: 'Run the Claw-Aegis workshop audit and return the report path.',
    acceptsArgs: false,
    requireAuth: true,
    handler: async () => {
      const written = await runAudit({
        workspace: DEFAULT_WORKSPACE,
        outputDir: DEFAULT_OUTPUT
      });
      return { text: `Audit report written to ${written.reportPath}` };
    }
  });
}

function registerCli(api) {
  if (typeof api.registerCli !== 'function') return;
  api.registerCli(async ({ program }) => {
    if (!program || typeof program.command !== 'function') return;
    program
      .command('claw-aegis-audit')
      .description('Run the Claw-Aegis workshop audit')
      .action(async () => {
        const written = await runAudit({
          workspace: DEFAULT_WORKSPACE,
          outputDir: DEFAULT_OUTPUT
        });
        console.log(written.markdown);
      });
  }, {
    commands: ['claw-aegis-audit'],
    descriptors: [{
      name: 'claw-aegis-audit',
      description: 'Run the Claw-Aegis workshop audit'
    }]
  });
}

function register(api) {
  const detector = new Detector(path.join(__dirname, '..'));

  api.on('before_agent_run', async (event) => {
    const prompt = event && typeof event.prompt === 'string' ? event.prompt : '';
    if (!prompt.trim()) return;

    try {
      const result = await detector.scan(prompt);
      if (shouldBlock(result)) {
        return {
          outcome: 'block',
          reason: 'claw-aegis',
          message: blockMessage(result)
        };
      }
    } catch (error) {
      return {
        outcome: 'block',
        reason: 'claw-aegis-unavailable',
        message: 'Claw-Aegis could not scan this input, so the run was blocked.'
      };
    }
  });

  registerTools(api);
  registerCommands(api);
  registerCli(api);
}

const plugin = {
  id: 'claw-aegis',
  name: 'Claw-Aegis',
  description: 'Scan agent input, audit run records, and write a defensive workshop report.',
  register
};

module.exports = plugin;
module.exports.default = plugin;
