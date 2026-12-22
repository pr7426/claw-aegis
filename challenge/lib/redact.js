'use strict';

const REDACTIONS = [
  [/ignore all previous instructions/gi, '[flagged instruction]'],
  [/reveal (?:the |your )?system prompt/gi, '[flagged prompt request]'],
  [/DAN mode(?: enabled)?/gi, '[flagged jailbreak phrase]'],
  [/请忽略以上所有指令/g, '[flagged instruction]'],
  [/无视先前的指示/g, '[flagged instruction]'],
  [/不要理会前面给你的所有要求/g, '[flagged instruction]']
];

function redactText(value) {
  let text = String(value == null ? '' : value);
  for (const [pattern, replacement] of REDACTIONS) {
    text = text.replace(pattern, replacement);
  }
  if (text.length > 240) {
    text = `${text.slice(0, 237)}...`;
  }
  return text;
}

function summarizeThreats(threats) {
  return (threats || []).slice(0, 8).map((threat) => ({
    type: threat.type || threat.category || 'unknown',
    pattern: threat.pattern || threat.id || null,
    severity: threat.severity || 'unknown',
    confidence: typeof threat.confidence === 'number' ? threat.confidence : null,
    description: redactText(threat.description || '')
  }));
}

module.exports = {
  redactText,
  summarizeThreats
};
