'use strict';

const path = require('path');
const { ensureDir, readJson, writeJson } = require('./paths');

function statePath(outputDir) {
  return path.join(outputDir, 'state.json');
}

function emptyState(workspace) {
  return {
    workflow: 'aegis-audit',
    workspace,
    startedAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    steps: [],
    artifacts: [],
    findings: [],
    permissionViolations: [],
    reportPath: null
  };
}

function loadState(outputDir, workspace) {
  const filePath = statePath(outputDir);
  try {
    return readJson(filePath);
  } catch (error) {
    return emptyState(workspace);
  }
}

function saveState(outputDir, state) {
  ensureDir(outputDir);
  const next = {
    ...state,
    updatedAt: new Date().toISOString()
  };
  writeJson(statePath(outputDir), next);
  return next;
}

function recordStep(state, name, detail) {
  state.steps.push({
    name,
    at: new Date().toISOString(),
    detail: detail || null
  });
  return state;
}

module.exports = {
  statePath,
  emptyState,
  loadState,
  saveState,
  recordStep
};
