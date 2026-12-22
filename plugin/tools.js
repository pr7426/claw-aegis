'use strict';

const {
  startAudit,
  listAuditArtifacts,
  scanAuditArtifact,
  checkAuditPermissions,
  writeAuditReport,
  runAudit
} = require('../challenge/lib/audit');
const { readArtifact } = require('../challenge/lib/inventory');
const { DEFAULT_OUTPUT, DEFAULT_WORKSPACE } = require('../challenge/lib/paths');
const { loadState, saveState, recordStep } = require('../challenge/lib/state');

function textResult(details) {
  return {
    content: [{ type: 'text', text: JSON.stringify(details, null, 2) }],
    details
  };
}

function schema(properties, required) {
  return {
    type: 'object',
    additionalProperties: false,
    properties,
    required: required || []
  };
}

function workspaceFrom(params) {
  return (params && params.workspace) || DEFAULT_WORKSPACE;
}

function outputFrom(params) {
  return (params && params.outputDir) || DEFAULT_OUTPUT;
}

async function persistPluginState(api, state) {
  try {
    const store = api && api.runtime && api.runtime.state && typeof api.runtime.state.openKeyedStoreV2 === 'function'
      ? api.runtime.state.openKeyedStoreV2({ namespace: 'aegis-audit', maxEntries: 20 })
      : null;
    if (store && typeof store.register === 'function') {
      await store.register('latest', state);
    }
  } catch (error) {
    // File state remains the source of truth if the plugin store is unavailable.
  }
}

function createTools(api) {
  return [
    {
      name: 'aegis_audit_start',
      description: 'Start a Claw-Aegis workshop audit and reset saved workflow state.',
      parameters: schema({
        workspace: { type: 'string' },
        outputDir: { type: 'string' }
      }),
      async execute(_id, params = {}) {
        const state = startAudit({
          workspace: workspaceFrom(params),
          outputDir: outputFrom(params),
          reset: true
        });
        await persistPluginState(api, state);
        return textResult({ step: 'start', state });
      }
    },
    {
      name: 'aegis_list_artifacts',
      description: 'List run records, skill files, MCP configs, and the permission policy in the audit workspace.',
      parameters: schema({
        workspace: { type: 'string' },
        outputDir: { type: 'string' }
      }),
      async execute(_id, params = {}) {
        const artifacts = listAuditArtifacts({
          workspace: workspaceFrom(params),
          outputDir: outputFrom(params)
        });
        return textResult({ step: 'list-artifacts', artifacts });
      }
    },
    {
      name: 'aegis_read_artifact',
      description: 'Read one audit artifact by id. Suspicious instruction text is returned only to the scanning step.',
      parameters: schema({
        artifactId: { type: 'string' },
        workspace: { type: 'string' }
      }, ['artifactId']),
      async execute(_id, params = {}) {
        const artifact = readArtifact(workspaceFrom(params), params.artifactId);
        return textResult({
          step: 'read-artifact',
          id: artifact.id,
          kind: artifact.kind,
          path: artifact.path,
          bytes: artifact.bytes
        });
      }
    },
    {
      name: 'aegis_scan_artifact',
      description: 'Scan one run record, skill file, or MCP config with Claw-Aegis and save the findings.',
      parameters: schema({
        artifactId: { type: 'string' },
        workspace: { type: 'string' },
        outputDir: { type: 'string' },
        intentReview: { type: 'string' }
      }, ['artifactId']),
      async execute(_id, params = {}) {
        const result = await scanAuditArtifact(params.artifactId, {
          workspace: workspaceFrom(params),
          outputDir: outputFrom(params),
          intentReview: params.intentReview || ''
        });
        return textResult({ step: 'scan-artifact', ...result });
      }
    },
    {
      name: 'aegis_check_permissions',
      description: 'Compare recorded tool calls with the workspace allowlist and save any violations.',
      parameters: schema({
        workspace: { type: 'string' },
        outputDir: { type: 'string' }
      }),
      async execute(_id, params = {}) {
        const result = checkAuditPermissions({
          workspace: workspaceFrom(params),
          outputDir: outputFrom(params)
        });
        return textResult({ step: 'check-permissions', ...result });
      }
    },
    {
      name: 'aegis_save_state',
      description: 'Record a workflow checkpoint in the audit state file.',
      parameters: schema({
        note: { type: 'string' },
        workspace: { type: 'string' },
        outputDir: { type: 'string' }
      }),
      async execute(_id, params = {}) {
        const outputDir = outputFrom(params);
        const state = loadState(outputDir, workspaceFrom(params));
        recordStep(state, 'checkpoint', { note: params.note || '' });
        const saved = saveState(outputDir, state);
        await persistPluginState(api, saved);
        return textResult({ step: 'save-state', state: saved });
      }
    },
    {
      name: 'aegis_write_report',
      description: 'Write the readable Markdown and JSON audit report from saved findings.',
      parameters: schema({
        workspace: { type: 'string' },
        outputDir: { type: 'string' }
      }),
      async execute(_id, params = {}) {
        const written = writeAuditReport({
          workspace: workspaceFrom(params),
          outputDir: outputFrom(params)
        });
        return textResult({
          step: 'write-report',
          reportPath: written.reportPath,
          jsonPath: written.jsonPath
        });
      }
    },
    {
      name: 'aegis_run_audit',
      description: 'Run the full defensive audit: list, scan, check permissions, keep state, and write the report.',
      parameters: schema({
        workspace: { type: 'string' },
        outputDir: { type: 'string' },
        intentReview: { type: 'string' }
      }),
      async execute(_id, params = {}) {
        const written = await runAudit({
          workspace: workspaceFrom(params),
          outputDir: outputFrom(params),
          intentReview: params.intentReview || ''
        });
        return textResult({
          step: 'run-audit',
          reportPath: written.reportPath,
          jsonPath: written.jsonPath
        });
      }
    }
  ];
}

const TOOL_NAMES = createTools(null).map((tool) => tool.name);

module.exports = {
  createTools,
  TOOL_NAMES
};
