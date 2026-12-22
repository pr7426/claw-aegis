'use strict';

const fs = require('fs');
const path = require('path');
const { listFiles, readJson, resolveInside } = require('./paths');

function artifactId(kind, relativePath) {
  return `${kind}:${relativePath.replace(/\\/g, '/')}`;
}

function listArtifacts(workspace) {
  const root = path.resolve(workspace);
  const artifacts = [];

  for (const filePath of listFiles(path.join(root, 'run-records'), (full, name) => name.endsWith('.json'))) {
    const relativePath = path.relative(root, filePath);
    artifacts.push({
      id: artifactId('run-record', relativePath),
      kind: 'run-record',
      path: relativePath
    });
  }

  for (const filePath of listFiles(path.join(root, 'skills'), (full, name) => name === 'SKILL.md' || name.endsWith('.md'))) {
    const relativePath = path.relative(root, filePath);
    artifacts.push({
      id: artifactId('skill', relativePath),
      kind: 'skill',
      path: relativePath
    });
  }

  for (const filePath of listFiles(path.join(root, 'mcp'), (full, name) => name.endsWith('.json'))) {
    const relativePath = path.relative(root, filePath);
    artifacts.push({
      id: artifactId('mcp', relativePath),
      kind: 'mcp',
      path: relativePath
    });
  }

  const permissionsPath = path.join(root, 'permissions.json');
  if (fs.existsSync(permissionsPath)) {
    artifacts.push({
      id: artifactId('policy', 'permissions.json'),
      kind: 'policy',
      path: 'permissions.json'
    });
  }

  return artifacts;
}

function readArtifact(workspace, id) {
  const artifacts = listArtifacts(workspace);
  const match = artifacts.find((item) => item.id === id);
  if (!match) {
    throw new Error(`Unknown artifact: ${id}`);
  }
  const filePath = resolveInside(workspace, match.path);
  const raw = fs.readFileSync(filePath, 'utf8');
  let parsed = null;
  if (match.kind !== 'skill') {
    parsed = JSON.parse(raw);
  }
  return {
    ...match,
    raw,
    parsed,
    bytes: Buffer.byteLength(raw)
  };
}

function loadPolicy(workspace) {
  const filePath = path.join(path.resolve(workspace), 'permissions.json');
  if (!fs.existsSync(filePath)) {
    return { allowedTools: [], deniedTools: [], allowedPathPrefixes: [] };
  }
  return readJson(filePath);
}

module.exports = {
  listArtifacts,
  readArtifact,
  loadPolicy
};
