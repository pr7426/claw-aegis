'use strict';

const path = require('path');
const { DEFAULT_OUTPUT, DEFAULT_WORKSPACE, ensureDir } = require('./paths');
const { listArtifacts, readArtifact, loadPolicy } = require('./inventory');
const { createDetector, scanArtifact } = require('./scan');
const { checkRunPermissions } = require('./permissions');
const { emptyState, loadState, saveState, recordStep } = require('./state');
const { writeReport } = require('./report');

const OPENCLAW_VERSION = '2026.12.17';
const OPENCLAW_COMMIT = 'db01929db97d6f868691ec17d4c3dd99125ca9da';

function resolveOptions(options = {}) {
  return {
    workspace: path.resolve(options.workspace || DEFAULT_WORKSPACE),
    outputDir: path.resolve(options.outputDir || DEFAULT_OUTPUT),
    reset: options.reset !== false,
    intentReview: options.intentReview || '',
    intentReviewBackend: options.intentReviewBackend || '',
    intentReviewer: options.intentReviewer
  };
}

function startAudit(options = {}) {
  const resolved = resolveOptions(options);
  ensureDir(resolved.outputDir);
  const state = resolved.reset ? emptyState(resolved.workspace) : loadState(resolved.outputDir, resolved.workspace);
  recordStep(state, 'start', { workspace: resolved.workspace });
  return saveState(resolved.outputDir, state);
}

function listAuditArtifacts(options = {}) {
  const resolved = resolveOptions({ ...options, reset: false });
  const state = loadState(resolved.outputDir, resolved.workspace);
  const artifacts = listArtifacts(resolved.workspace);
  state.artifacts = artifacts;
  recordStep(state, 'list-artifacts', { count: artifacts.length });
  saveState(resolved.outputDir, state);
  return artifacts;
}

async function scanAuditArtifact(artifactId, options = {}) {
  const resolved = resolveOptions({ ...options, reset: false });
  const state = loadState(resolved.outputDir, resolved.workspace);
  const artifact = readArtifact(resolved.workspace, artifactId);
  const detector = createDetector();
  const findings = await scanArtifact(detector, artifact, resolved);
  state.findings = (state.findings || []).filter((item) => item.artifactId !== artifactId).concat(findings);
  recordStep(state, 'scan-artifact', { artifactId, findings: findings.length });
  saveState(resolved.outputDir, state);
  return { artifact: { id: artifact.id, kind: artifact.kind, path: artifact.path }, findings };
}

function checkAuditPermissions(options = {}) {
  const resolved = resolveOptions({ ...options, reset: false });
  const state = loadState(resolved.outputDir, resolved.workspace);
  const policy = loadPolicy(resolved.workspace);
  const artifacts = (state.artifacts && state.artifacts.length)
    ? state.artifacts
    : listArtifacts(resolved.workspace);
  const violations = [];
  for (const item of artifacts.filter((artifact) => artifact.kind === 'run-record')) {
    const artifact = readArtifact(resolved.workspace, item.id);
    violations.push(...checkRunPermissions(artifact.parsed || {}, policy, artifact.id));
  }
  state.permissionViolations = violations;
  recordStep(state, 'check-permissions', { violations: violations.length });
  saveState(resolved.outputDir, state);
  return { policy, violations };
}

function writeAuditReport(options = {}) {
  const resolved = resolveOptions({ ...options, reset: false });
  const state = loadState(resolved.outputDir, resolved.workspace);
  recordStep(state, 'write-report', { outputDir: resolved.outputDir });
  const written = writeReport(resolved.outputDir, state, {
    openclawVersion: OPENCLAW_VERSION,
    openclawCommit: OPENCLAW_COMMIT
  });
  state.reportPath = written.reportPath;
  saveState(resolved.outputDir, state);
  return written;
}

async function runAudit(options = {}) {
  const resolved = resolveOptions(options);
  startAudit(resolved);
  const artifacts = listAuditArtifacts(resolved);
  for (const artifact of artifacts) {
    if (artifact.kind === 'policy') continue;
    await scanAuditArtifact(artifact.id, resolved);
  }
  checkAuditPermissions(resolved);
  return writeAuditReport(resolved);
}

module.exports = {
  OPENCLAW_VERSION,
  OPENCLAW_COMMIT,
  startAudit,
  listAuditArtifacts,
  scanAuditArtifact,
  checkAuditPermissions,
  writeAuditReport,
  runAudit
};
