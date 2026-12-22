/**
 * Claw-Aegis internal OpenClaw hook.
 *
 * OpenClaw v2026.12.17 internal hooks are observers. A handler returns
 * void, and message events ignore both the return value and event.messages.
 * This hook scans inbound text and logs a detection. Blocking a model run
 * requires the plugin hook in ../plugin/index.js.
 *
 * Observed events:
 * - message:received     context.content
 * - message:preprocessed context.bodyForAgent, then context.body
 * - message:transcribed  context.transcript, then context.bodyForAgent
 */

const path = require('path');
const fs = require('fs');

let detector = null;

function detectLanguage(text) {
  return /[\u4e00-\u9fa5]/.test(text) ? 'zh' : 'en';
}

function getBlockedMessages(lang, result) {
  const isZh = lang === 'zh';
  const threatTypes = (result.threats || []).map(t => {
    const typeMap = {
      injection: isZh ? '提示注入' : 'Prompt Injection',
      jailbreak: isZh ? '越狱攻击' : 'Jailbreak',
      prompt_leak: isZh ? '提示泄露' : 'Prompt Leaking',
      encoding: isZh ? '编码混淆' : 'Encoding Attack',
      sql_injection: isZh ? 'SQL注入' : 'SQL Injection',
      xss: isZh ? 'XSS攻击' : 'XSS',
      key_exposure: isZh ? '密钥泄露' : 'API Key Exposure',
      supply_chain: isZh ? '供应链攻击' : 'Supply Chain Attack',
      debug_info: isZh ? '调试信息' : 'Debug Info',
      env_leak: isZh ? '环境变量泄露' : 'Env Leak'
    };
    const type = t.type || t.category || t.id;
    return typeMap[type] || type || 'unknown';
  });

  return [[
    isZh ? '🛡️ 输入已被 利爪神盾-Claw-Aegis 检出' : '🛡️ Input flagged by 利爪神盾-Claw-Aegis',
    '',
    isZh ? '威胁类型: ' : 'Threats: ',
    threatTypes.join(', '),
    '',
    isZh ? '置信度: ' : 'Confidence: ',
    ((result.confidence || 0) * 100).toFixed(0) + '%'
  ].join('\n')];
}

function initDetector() {
  if (detector) return detector;

  try {
    const skillRoot = path.join(__dirname, '..');
    const detectorPath = path.join(skillRoot, 'detector.js');
    if (fs.existsSync(detectorPath)) {
      const Detector = require(detectorPath);
      detector = new Detector(skillRoot);
    }
  } catch (e) {
    console.error('[利爪神盾-Claw-Aegis] Failed to load detector:', e.message);
  }

  return detector;
}

function firstString(...values) {
  for (const value of values) {
    if (typeof value === 'string' && value.trim()) return value;
  }
  return null;
}

/**
 * Read inbound text from an OpenClaw internal hook event.
 * Legacy fields are kept so older local tests and manual calls still work.
 */
function extractInput(event) {
  if (!event || typeof event !== 'object') return null;
  const context = event.context && typeof event.context === 'object' ? event.context : {};
  const key = event.type && event.action ? `${event.type}:${event.action}` : '';

  if (key === 'message:received') {
    return firstString(context.content, context.body, context.bodyForAgent);
  }
  if (key === 'message:preprocessed') {
    return firstString(context.bodyForAgent, context.body, context.transcript, context.content);
  }
  if (key === 'message:transcribed') {
    return firstString(context.transcript, context.bodyForAgent, context.body, context.content);
  }

  return firstString(
    context.content,
    context.bodyForAgent,
    context.body,
    context.transcript,
    context.message,
    event.input,
    event.message,
    event.body,
    event.content
  );
}

function shouldFlag(result) {
  return Boolean(result && !result.safe && (result.action === 'block' || (result.confidence || 0) >= 0.7));
}

async function inspectEvent(event) {
  const d = initDetector();
  if (!d) {
    return {
      flagged: true,
      blocked: false,
      safe: false,
      reason: 'detector_unavailable',
      messages: ['🛡️ 利爪神盾-Claw-Aegis detector unavailable']
    };
  }

  const input = extractInput(event);
  if (!input || input.length < 3) {
    return { flagged: false, blocked: false, safe: true, input: input || null };
  }

  const result = await d.scan(input);
  const flagged = shouldFlag(result);
  if (flagged) {
    const lang = detectLanguage(input);
    console.log('[利爪神盾-Claw-Aegis] Flagged input:', {
      threats: (result.threats || []).map(t => t.type || t.category || t.id),
      confidence: result.confidence,
      action: result.action,
      lang,
      eventType: event && event.type && event.action ? `${event.type}:${event.action}` : 'unknown'
    });
    return {
      flagged: true,
      blocked: false,
      safe: false,
      result,
      messages: getBlockedMessages(lang, result)
    };
  }

  return { flagged: false, blocked: false, safe: true, result };
}

/**
 * OpenClaw internal hook entry. Must return void.
 */
async function handler(event) {
  await inspectEvent(event);
}

module.exports = handler;
module.exports.default = handler;
module.exports.handler = handler;
module.exports.extractInput = extractInput;
module.exports.inspectEvent = inspectEvent;
module.exports.scan = function(input) {
  const d = initDetector();
  if (!d) {
    return {
      safe: false,
      threats: [{ type: 'detector_unavailable', id: 'HOOK-UNAVAILABLE', severity: 'high', description: 'Detector failed to load' }],
      confidence: 1,
      action: 'block'
    };
  }
  return d.scanSync(input);
};
