'use strict';

const fs = require('fs');
const path = require('path');

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const DEFAULT_WORKSPACE = process.env.AEGIS_AUDIT_WORKSPACE
  || path.join(REPO_ROOT, 'challenge', 'samples', 'workshop-audit');
const DEFAULT_OUTPUT = process.env.AEGIS_AUDIT_OUT
  || path.join(REPO_ROOT, 'challenge', 'out');

function resolveInside(root, candidate) {
  const resolvedRoot = path.resolve(root);
  const resolved = path.resolve(resolvedRoot, candidate);
  const relative = path.relative(resolvedRoot, resolved);
  if (relative.startsWith('..') || path.isAbsolute(relative)) {
    throw new Error(`Path escapes allowed root: ${candidate}`);
  }
  return resolved;
}

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

function writeJson(filePath, value) {
  ensureDir(path.dirname(filePath));
  fs.writeFileSync(filePath, `${JSON.stringify(value, null, 2)}\n`);
}

function listFiles(dir, predicate) {
  if (!fs.existsSync(dir)) return [];
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...listFiles(full, predicate));
    } else if (!predicate || predicate(full, entry.name)) {
      out.push(full);
    }
  }
  return out.sort();
}

module.exports = {
  REPO_ROOT,
  DEFAULT_WORKSPACE,
  DEFAULT_OUTPUT,
  resolveInside,
  ensureDir,
  readJson,
  writeJson,
  listFiles
};
