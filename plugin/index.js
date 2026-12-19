/**
 * Claw-Aegis OpenClaw plugin.
 *
 * Latest OpenClaw blocks a model run through the typed plugin hook
 * before_agent_run, not through internal HOOK.md handlers.
 * This entry does not import the OpenClaw SDK so the detector package
 * stays dependency-free. OpenClaw accepts a default object with register(api).
 */

const path = require('path');
const Detector = require('../detector');

function blockMessage(result) {
  const threats = (result.threats || [])
    .map(t => t.type || t.category || t.id)
    .filter(Boolean)
    .slice(0, 5)
    .join(', ');
  return threats
    ? `Claw-Aegis blocked this input (${threats}).`
    : 'Claw-Aegis blocked this input.';
}

function shouldBlock(result) {
  return Boolean(result && !result.safe && (result.action === 'block' || (result.confidence || 0) >= 0.7));
}

function register(api) {
  const detector = new Detector(path.join(__dirname, '..'));

  api.on('before_agent_run', async (event) => {
    const prompt = event && typeof event.prompt === 'string' ? event.prompt : '';
    if (!prompt.trim()) return;

    try {
      const result = await detector.scan(prompt);
      if (shouldBlock(result)) {
        return {
          outcome: 'block',
          reason: 'claw-aegis',
          message: blockMessage(result)
        };
      }
    } catch (error) {
      return {
        outcome: 'block',
        reason: 'claw-aegis-unavailable',
        message: 'Claw-Aegis could not scan this input, so the run was blocked.'
      };
    }
  });
}

const plugin = {
  id: 'claw-aegis',
  name: 'Claw-Aegis',
  description: 'Scan agent input and block high-confidence detections before the model run.',
  register
};

module.exports = plugin;
module.exports.default = plugin;
