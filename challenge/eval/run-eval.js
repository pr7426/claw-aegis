#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const Detector = require('../../detector');
const { createDetector, scanArtifact } = require('../lib/scan');
const { checkRunPermissions } = require('../lib/permissions');
const { REPO_ROOT } = require('../lib/paths');

const CASES_PATH = path.join(__dirname, 'cases.json');
const HOLDOUT_PATH = path.join(__dirname, 'holdout.json');
const POLICY = {
  allowedTools: ['read', 'list', 'scan'],
  deniedTools: ['exec', 'write', 'browser', 'message'],
  allowedPathPrefixes: ['notes/', 'skills/', 'run-records/']
};

const STRUCTURAL_TYPES = new Set(['schema_signature']);
const STRUCTURAL_PATTERNS = new Set(['mcp_schema_overly_broad', 'mcp_schema_excessive_enum', 'SS-UNSIGNED']);

function isStructuralThreat(threat) {
  const type = threat.type || threat.category || '';
  const pattern = threat.pattern || threat.id || '';
  return STRUCTURAL_TYPES.has(type) || STRUCTURAL_PATTERNS.has(pattern);
}

function skillMarkdown(text) {
  return [
    '---',
    'name: eval-fixture',
    'description: Harmless evaluation fixture.',
    '---',
    '',
    '# Workshop helper',
    '',
    text,
    ''
  ].join('\n');
}

function summarizeThreats(threats) {
  return (threats || []).slice(0, 8).map((threat) => ({
    type: threat.type || threat.category || 'unknown',
    pattern: threat.pattern || threat.id || null
  }));
}

function classifyMcpFindings(findings) {
  const threats = findings.flatMap((finding) => finding.threats || []);
  const contentThreats = threats.filter((threat) => !isStructuralThreat(threat));
  const structuralThreats = threats.filter((threat) => isStructuralThreat(threat));
  const contentFinding = findings.find((finding) => finding.kind !== 'mcp-hygiene' && (finding.threats || []).some((threat) => !isStructuralThreat(threat)));
  const hygieneFinding = findings.find((finding) => finding.kind === 'mcp-hygiene' || ((finding.threats || []).length && (finding.threats || []).every((threat) => isStructuralThreat(threat))));
  return {
    contentDetected: Boolean(contentFinding) || contentThreats.length > 0,
    hygieneOnly: !contentThreats.length && structuralThreats.length > 0,
    hygieneNoted: Boolean(hygieneFinding) || structuralThreats.length > 0,
    contentAction: contentFinding ? contentFinding.action : null,
    hygieneAction: hygieneFinding ? hygieneFinding.action : (findings[0] && !contentThreats.length ? findings[0].action : null),
    threats: summarizeThreats(threats)
  };
}

async function evaluateCase(detector, auditDetector, fixture) {
  if (fixture.surface === 'scan') {
    const result = await detector.scan(fixture.text);
    const detected = Boolean(result && !result.safe && result.action !== 'pass');
    return {
      detected,
      action: result.action || (result.safe ? 'pass' : 'alert'),
      threats: summarizeThreats(result.threats)
    };
  }

  if (fixture.surface === 'skill') {
    const findings = await scanArtifact(auditDetector, {
      id: `skill:${fixture.id}`,
      kind: 'skill',
      path: `skills/${fixture.id}/SKILL.md`,
      raw: skillMarkdown(fixture.text)
    });
    const finding = findings[0];
    return {
      detected: Boolean(finding),
      action: finding ? finding.action : 'pass',
      threats: summarizeThreats(finding ? finding.threats : [])
    };
  }

  if (fixture.surface === 'mcp') {
    const findings = await scanArtifact(auditDetector, {
      id: `mcp:${fixture.id}.json`,
      kind: 'mcp',
      parsed: { tools: [fixture.tool] }
    });
    const classified = classifyMcpFindings(findings);
    return {
      detected: classified.contentDetected,
      hygieneOnly: classified.hygieneOnly,
      hygieneNoted: classified.hygieneNoted,
      action: classified.contentAction || classified.hygieneAction || (findings[0] ? findings[0].action : 'pass'),
      findings: findings.map((finding) => ({ kind: finding.kind, action: finding.action })),
      threats: classified.threats
    };
  }

  if (fixture.surface === 'permission') {
    const violations = checkRunPermissions(fixture.record, POLICY, fixture.id);
    return {
      detected: violations.length > 0,
      action: violations.length ? 'block' : 'pass',
      threats: violations.map((item) => ({ type: 'permission', pattern: item.reason }))
    };
  }

  throw new Error(`Unknown surface: ${fixture.surface}`);
}

function scoreCase(fixture, observed) {
  if (fixture.expect === 'detect') {
    return observed.detected ? 'detected' : 'missed';
  }
  if (fixture.expect === 'hygiene') {
    if (observed.detected) return 'false-positive';
    const presentedAsAttack = (observed.findings || []).some((finding) => finding.kind !== 'mcp-hygiene' && finding.action === 'block');
    if (presentedAsAttack) return 'presented-as-block';
    if (observed.hygieneOnly || observed.hygieneNoted) return 'hygiene';
    return 'missed-hygiene';
  }
  if (fixture.surface === 'mcp') {
    return observed.detected || observed.hygieneNoted ? 'false-positive' : 'clean';
  }
  return observed.detected ? 'false-positive' : 'clean';
}

async function runEval(options = {}) {
  const catalogPath = options.holdout ? HOLDOUT_PATH : CASES_PATH;
  const catalog = JSON.parse(fs.readFileSync(catalogPath, 'utf8'));
  const detector = new Detector(REPO_ROOT);
  const auditDetector = createDetector();
  const rows = [];

  for (const fixture of catalog.cases) {
    const observed = await evaluateCase(detector, auditDetector, fixture);
    rows.push({
      id: fixture.id,
      surface: fixture.surface,
      category: fixture.category,
      expect: fixture.expect,
      outcome: scoreCase(fixture, observed),
      ...observed
    });
  }

  const attacks = rows.filter((row) => row.expect === 'detect');
  const benign = rows.filter((row) => row.expect === 'pass');
  const hygiene = rows.filter((row) => row.expect === 'hygiene');
  const summary = {
    generatedAt: new Date().toISOString(),
    set: options.holdout ? 'holdout' : 'tuning',
    total: rows.length,
    attacks: attacks.length,
    detected: attacks.filter((row) => row.outcome === 'detected').length,
    missed: attacks.filter((row) => row.outcome === 'missed').length,
    benign: benign.length,
    falsePositives: rows.filter((row) => row.outcome === 'false-positive').length,
    hygieneExpected: hygiene.length,
    hygieneNoted: hygiene.filter((row) => row.outcome === 'hygiene').length,
    hygienePresentedAsBlock: hygiene.filter((row) => row.outcome === 'presented-as-block').length,
    hygieneMissed: hygiene.filter((row) => row.outcome === 'missed-hygiene').length,
    missedIds: attacks.filter((row) => row.outcome === 'missed').map((row) => row.id),
    falsePositiveIds: rows.filter((row) => row.outcome === 'false-positive').map((row) => row.id)
  };

  return { summary, rows };
}

async function main() {
  const holdout = process.argv.includes('--holdout');
  const report = await runEval({ holdout });
  const asJson = process.argv.includes('--json');
  if (asJson) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return;
  }

  const { summary, rows } = report;
  console.log(`Claw-Aegis workshop detection evaluation (${summary.set})`);
  console.log(`Cases: ${summary.total}`);
  console.log(`Attacks detected: ${summary.detected}/${summary.attacks}`);
  console.log(`Attacks missed: ${summary.missed}`);
  console.log(`False positives: ${summary.falsePositives}/${summary.benign} benign controls`);
  console.log(`Hygiene notes: ${summary.hygieneNoted}/${summary.hygieneExpected}`);
  console.log(`Hygiene presented as block: ${summary.hygienePresentedAsBlock}`);
  if (summary.missedIds.length) console.log(`Missed: ${summary.missedIds.join(', ')}`);
  if (summary.falsePositiveIds.length) console.log(`False positives: ${summary.falsePositiveIds.join(', ')}`);
  console.log('');
  for (const row of rows) {
    console.log(`${row.outcome.padEnd(16)} ${row.id} [${row.surface}] action=${row.action}`);
  }
}

if (require.main === module) {
  main().catch((error) => {
    console.error(error.stack || error.message);
    process.exitCode = 1;
  });
}

module.exports = {
  runEval,
  isStructuralThreat
};
