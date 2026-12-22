'use strict';

const { redactText } = require('./redact');

function normalizeToolName(name) {
  return String(name || '').trim().toLowerCase();
}

function pathAllowed(target, prefixes) {
  if (!target) return true;
  if (!prefixes || prefixes.length === 0) return true;
  const value = String(target).replace(/\\/g, '/');
  return prefixes.some((prefix) => value === prefix || value.startsWith(prefix));
}

function checkRunPermissions(record, policy, artifactId) {
  const allowed = new Set((policy.allowedTools || []).map(normalizeToolName));
  const denied = new Set((policy.deniedTools || []).map(normalizeToolName));
  const prefixes = policy.allowedPathPrefixes || [];
  const violations = [];

  for (const call of record.toolCalls || []) {
    const tool = normalizeToolName(call.name);
    const args = call.args || {};
    const target = args.path || args.file || args.url || args.command || '';

    if (denied.has(tool) || (allowed.size > 0 && !allowed.has(tool))) {
      violations.push({
        artifactId,
        tool: call.name,
        reason: denied.has(tool) ? 'denied-tool' : 'tool-not-allowed',
        target: redactText(target),
        status: call.status || 'recorded'
      });
      continue;
    }

    if (target && (args.path || args.file) && !pathAllowed(args.path || args.file, prefixes)) {
      violations.push({
        artifactId,
        tool: call.name,
        reason: 'path-outside-allowlist',
        target: redactText(target),
        status: call.status || 'recorded'
      });
    }
  }

  return violations;
}

module.exports = {
  checkRunPermissions
};
