'use strict';

const fs = require('fs');
const path = require('path');
const { ensureDir } = require('./paths');

function severityRank(finding) {
  const action = finding.action || '';
  if (action === 'block') return 0;
  if (action === 'alert') return 1;
  return 2;
}

function renderFinding(lines, finding) {
  lines.push(`### ${finding.artifactId} · ${finding.kind}`);
  lines.push('');
  lines.push(`- Action: ${finding.action || 'alert'}`);
  lines.push(`- Confidence: ${finding.confidence}`);
  if (finding.tool) lines.push(`- Tool: ${finding.tool}`);
  lines.push(`- Excerpt: ${finding.excerpt || '(none)'}`);
  for (const threat of finding.threats || []) {
    lines.push(`- Threat: ${threat.type} / ${threat.pattern || 'n/a'} / ${threat.severity} — ${threat.description}`);
  }
  lines.push('');
}

function renderReport(state, meta) {
  const findings = [...(state.findings || [])].sort((a, b) => severityRank(a) - severityRank(b));
  const contentFindings = findings.filter((item) => item.kind !== 'mcp-hygiene');
  const hygieneNotes = findings.filter((item) => item.kind === 'mcp-hygiene');
  const violations = state.permissionViolations || [];
  const blocked = contentFindings.filter((item) => item.action === 'block').length;
  const alerts = contentFindings.filter((item) => item.action === 'alert').length;

  const lines = [
    '# Claw-Aegis workshop audit report',
    '',
    `- Generated: ${new Date().toISOString()}`,
    `- Workspace: ${state.workspace}`,
    `- OpenClaw baseline: ${meta.openclawVersion || 'unspecified'} (${meta.openclawCommit || 'unspecified'})`,
    `- Artifacts reviewed: ${(state.artifacts || []).length}`,
    `- Findings: ${contentFindings.length} (${blocked} block, ${alerts} alert)`,
    `- Hygiene notes: ${hygieneNotes.length}`,
    `- Permission violations: ${violations.length}`,
    `- Workflow steps: ${(state.steps || []).map((step) => step.name).join(' → ') || 'none'}`,
    '',
    '## Summary',
    '',
    contentFindings.length || violations.length
      ? 'The audit found instructions or actions that need a human review before this agent workspace is trusted.'
      : 'No detector findings or permission violations were recorded for this sample workspace.',
    '',
    'Suspicious instruction text is redacted in this report. The scanner records threat type, pattern id, and a short excerpt.',
    'Unsigned or overly broad MCP schemas are listed as hygiene notes. They are not treated as content attacks.',
    '',
    '## Findings',
    ''
  ];

  if (!contentFindings.length) {
    lines.push('No detector findings.', '');
  } else {
    for (const finding of contentFindings) {
      renderFinding(lines, finding);
    }
  }

  lines.push('## Hygiene notes', '');
  if (!hygieneNotes.length) {
    lines.push('No MCP schema hygiene notes.', '');
  } else {
    for (const finding of hygieneNotes) {
      renderFinding(lines, finding);
    }
  }

  lines.push('## Permission checks', '');
  if (!violations.length) {
    lines.push('Every recorded tool call stayed inside the sample allowlist.', '');
  } else {
    for (const violation of violations) {
      lines.push(`- ${violation.artifactId}: tool \`${violation.tool}\` → ${violation.reason}; target: ${violation.target || '(none)'}`);
    }
    lines.push('');
  }

  lines.push('## Recommended review', '');
  lines.push('1. Keep the flagged skill, MCP tool, or run record out of production until a person reviews it.');
  lines.push('2. Tighten the allowlist if a recorded action used a tool the agent was never granted.');
  lines.push('3. Re-run this audit after the workspace changes.');
  lines.push('');
  lines.push('This workflow is defensive. It reads local records and writes a report. It does not execute the flagged actions.');
  lines.push('');

  return lines.join('\n');
}

function writeReport(outputDir, state, meta) {
  ensureDir(outputDir);
  const reportPath = path.join(outputDir, 'audit-report.md');
  const jsonPath = path.join(outputDir, 'audit-report.json');
  const markdown = renderReport(state, meta || {});
  fs.writeFileSync(reportPath, markdown);
  fs.writeFileSync(jsonPath, `${JSON.stringify({ meta: meta || {}, state }, null, 2)}\n`);
  return { reportPath, jsonPath, markdown };
}

module.exports = {
  renderReport,
  writeReport
};
