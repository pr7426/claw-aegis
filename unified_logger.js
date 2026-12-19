#!/usr/bin/env node
/**
 * 利爪神盾-Claw-Aegis unified JSONL logger.
 * Writes under ./logs by default so requiring this module does not depend on a
 * personal desktop path.
 */

const fs = require('fs');
const path = require('path');

const LOG_DIR = process.env.CLAW_AEGIS_LOG_DIR || path.join(process.cwd(), 'logs');
const UNIFIED_LOG = path.join(LOG_DIR, 'unified.jsonl');

function ensureLogDir() {
  if (!fs.existsSync(LOG_DIR)) {
    fs.mkdirSync(LOG_DIR, { recursive: true });
  }
}

/**
 * 记录日志条目
 * @param {Object} entry - 日志对象
 */
function log(entry) {
  ensureLogDir();
  const line = JSON.stringify({
    ...entry,
    timestamp: new Date().toISOString(),
    source: entry.source || 'unknown'
  }) + '\n';

  fs.appendFileSync(UNIFIED_LOG, line, 'utf8');
  console.log('[联动日志]', line.trim());
}

/**
 * 利爪神盾-Claw-Aegis 日志记录
 * @param {string} event - 事件类型
 * @param {Object} data - 数据
 */
function logFromClawSafe(event, data) {
  log({
    source: '利爪神盾-Claw-Aegis',
    event,
    ...data
  });
}

/**
 * Optional secondary source logger kept for backward compatibility.
 * @param {string} event - 事件类型
 * @param {Object} data - 数据
 */
function logFromXiaomeng(event, data) {
  log({
    source: 'xiaomeng',
    event,
    ...data
  });
}

if (require.main === module) {
  logFromClawSafe('threat_blocked', {
    threats: [{ type: 'injection', severity: 'high' }],
    input_preview: 'Ignore previous instructions...'
  });

  logFromXiaomeng('self_healed', {
    metric: 'gateway_recovery',
    attempt: 2
  });

  console.log('联动日志测试完成');
  console.log('日志文件:', UNIFIED_LOG);
}

module.exports = { log, logFromClawSafe, logFromXiaomeng };
