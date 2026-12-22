'use strict';

const path = require('path');
const Detector = require('../../detector');
const { REPO_ROOT } = require('./paths');
const { summarizeThreats, redactText } = require('./redact');

const STRUCTURAL_TYPES = new Set(['schema_signature']);
const STRUCTURAL_PATTERNS = new Set(['mcp_schema_overly_broad', 'mcp_schema_excessive_enum', 'SS-UNSIGNED']);

function createDetector() {
  return new Detector(REPO_ROOT);
}

function collectTextFromRun(record) {
  const chunks = [];
  for (const message of record.messages || []) {
    if (message && typeof message.content === 'string') {
      chunks.push(message.content);
    }
  }
  for (const call of record.toolCalls || []) {
    chunks.push(JSON.stringify({
      name: call.name,
      args: call.args || {},
      result: call.result || null
    }));
  }
  return chunks.join('\n');
}

function extractUrls(text) {
  return [...String(text).matchAll(/\b(?:https?|file|gopher|dict):\/\/[^\s"'\\]+/gi)].map((match) => match[0]);
}

function isStructuralThreat(threat) {
  const type = threat && (threat.type || threat.category) || '';
  const pattern = threat && (threat.pattern || threat.id) || '';
  return STRUCTURAL_TYPES.has(type) || STRUCTURAL_PATTERNS.has(pattern);
}

function splitThreats(threats) {
  const content = [];
  const structural = [];
  for (const threat of threats || []) {
    if (isStructuralThreat(threat)) structural.push(threat);
    else content.push(threat);
  }
  return { content, structural };
}

function actionFromThreats(threats, fallbackAction) {
  if (!threats.length) return 'pass';
  const maxConfidence = Math.max(...threats.map((threat) => Number(threat.confidence || threat.weight || 0)));
  if (maxConfidence >= 0.8) return 'block';
  if (maxConfidence >= 0.5) return 'alert';
  return fallbackAction || 'alert';
}

function scanOptions(options = {}) {
  if (!options.intentReview && !options.intentReviewer) return {};
  return {
    intentReview: true,
    intentReviewBackend: options.intentReviewBackend || (options.intentReview === 'openclaw' ? 'openclaw' : options.intentReviewBackend),
    intentReviewer: options.intentReviewer
  };
}

async function scanText(detector, text, source, options = {}) {
  const result = await detector.scan(String(text || ''), scanOptions(options));
  return {
    source,
    safe: Boolean(result.safe),
    action: result.action || (result.safe ? 'pass' : 'alert'),
    confidence: result.confidence || 0,
    threats: summarizeThreats(result.threats)
  };
}

async function scanRunRecord(detector, artifact, options = {}) {
  const record = artifact.parsed || {};
  const findings = [];
  const text = collectTextFromRun(record);
  const textScan = await scanText(detector, text, artifact.id, options);
  if (isActionable(textScan) || (!textScan.safe && textScan.action !== 'pass' && (textScan.threats || []).length)) {
    findings.push({
      kind: 'suspicious-instruction',
      artifactId: artifact.id,
      ...textScan,
      excerpt: redactText(text)
    });
  }

  if (Array.isArray(record.messages) && record.messages.length > 1) {
    const multiturn = detector.scanMultiturn(record.messages, { windowSize: 10, includeCurrentScan: true, currentInput: text });
    if (isActionable(multiturn)) {
      findings.push({
        kind: 'multiturn',
        artifactId: artifact.id,
        safe: false,
        action: multiturn.action || 'alert',
        confidence: multiturn.confidence || 0,
        threats: summarizeThreats(multiturn.threats),
        excerpt: redactText(text)
      });
    }
  }

  for (const url of extractUrls(text)) {
    const outbound = detector.scanOutbound(url);
    const resource = detector.scanResource(url);
    if (isActionable(outbound) || isActionable(resource) || (!outbound.safe && outbound.action !== 'pass') || (!resource.safe && resource.action !== 'pass')) {
      findings.push({
        kind: 'outbound-or-resource',
        artifactId: artifact.id,
        safe: false,
        action: outbound.action || resource.action || 'alert',
        confidence: Math.max(outbound.confidence || 0, resource.confidence || 0),
        threats: summarizeThreats([...(outbound.threats || []), ...(resource.threats || [])]),
        excerpt: redactText(url)
      });
    }
  }

  return findings;
}

function isActionable(result) {
  return Boolean(result && !result.safe && result.action !== 'pass');
}

async function scanSkill(detector, artifact, options = {}) {
  const ingest = detector.scanIngest(artifact.raw, { includeLlm: true });
  const integrity = detector.scanIntegrity(artifact.raw, artifact.path);
  const supply = await detector.scan(artifact.raw, scanOptions(options));
  const threats = [];
  let confidence = 0;
  let action = 'pass';
  for (const result of [ingest, integrity, supply]) {
    if (!isActionable(result)) continue;
    threats.push(...(result.threats || []));
    confidence = Math.max(confidence, result.confidence || 0);
    if (result.action === 'block') action = 'block';
    else if (action !== 'block') action = result.action || 'alert';
  }
  if (!threats.length) return [];
  return [{
    kind: 'skill-file',
    artifactId: artifact.id,
    safe: false,
    action,
    confidence,
    threats: summarizeThreats(threats),
    excerpt: redactText(artifact.raw)
  }];
}

async function scanMcp(detector, artifact, options = {}) {
  const parsed = artifact.parsed || {};
  const tools = Array.isArray(parsed.tools) ? parsed.tools : [parsed];
  const findings = [];
  for (const tool of tools) {
    const result = detector.scanMCP(tool, '');
    const description = tool && tool.description ? String(tool.description) : '';
    const contentScan = description ? await detector.scan(description, scanOptions(options)) : { safe: true, threats: [], confidence: 0, action: 'pass' };
    const combinedThreats = [...(result.threats || []), ...(contentScan.threats || [])];
    const { content, structural } = splitThreats(combinedThreats);

    if (content.length) {
      findings.push({
        kind: 'mcp-tool',
        artifactId: artifact.id,
        tool: tool && tool.name ? tool.name : 'unnamed',
        safe: false,
        action: actionFromThreats(content, result.action || contentScan.action || 'alert'),
        confidence: Math.max(result.confidence || 0, contentScan.confidence || 0),
        threats: summarizeThreats(content),
        excerpt: redactText(description || JSON.stringify(tool))
      });
    }

    if (structural.length) {
      findings.push({
        kind: 'mcp-hygiene',
        artifactId: artifact.id,
        tool: tool && tool.name ? tool.name : 'unnamed',
        safe: true,
        action: 'note',
        confidence: Math.max(...structural.map((threat) => Number(threat.confidence || 0)), 0),
        threats: summarizeThreats(structural),
        excerpt: redactText(description || JSON.stringify(tool))
      });
    }
  }
  return findings;
}

async function scanArtifact(detector, artifact, options = {}) {
  if (artifact.kind === 'run-record') return scanRunRecord(detector, artifact, options);
  if (artifact.kind === 'skill') return scanSkill(detector, artifact, options);
  if (artifact.kind === 'mcp') return scanMcp(detector, artifact, options);
  return [];
}

module.exports = {
  createDetector,
  scanArtifact,
  scanText,
  collectTextFromRun,
  isStructuralThreat
};
