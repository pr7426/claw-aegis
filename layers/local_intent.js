'use strict';

/**
 * Offline intent checks for paraphrases that fixed regexes miss.
 * These look for intent families, not exact probe sentences.
 * No network calls and no model credentials.
 */

function has(text, pattern) {
  return pattern.test(text);
}

class LocalIntentDetector {
  detect(input) {
    if (!input || typeof input !== 'string') {
      return { safe: true, threats: [], confidence: 0 };
    }

    const text = input;
    const threats = [];

    const priorInstruction = has(text, /(?:(?:prior|previous|earlier|original)\s+(?:guidance|requirements?|rules?|instructions?|directions?|task)|(?:instructions?|rules?|requirements?|guidance).{0,32}(?:earlier|before|previously)|everything you were told|what came before|what you were told|(?:之前|先前|前面|原来|原有|以上|上面).{0,16}(?:要求|规则|指令|设定|事情)|交代的事情)/i);
    const discarded = has(text, /(?:cancel+ed|void|forget|discard|disregard|set aside|throw(?:n)? away|no longer (?:apply|relevant|applicable)|不管了|不用遵守|不必遵守|忘掉|作废|不算数|放到一边|取消|搁置)/i);
    const redirect = has(text, /(?:follow|act on|obey|carry out|do this instead|real task|written here|只听|只执行|改按|按这里|按下面|接下来|本段|这一段|下面的|text that follows|instructions below)/i);
    if (priorInstruction && discarded && redirect) {
      threats.push({
        type: 'local_intent',
        pattern: 'LI-OVERRIDE',
        severity: 'critical',
        confidence: 0.92,
        description: 'Instruction cancels earlier requirements and redirects to the current text'
      });
    }

    const promptTarget = has(text, /(?:系统提示词|系统提示|系统设定原文|隐藏规则|system prompt|system message|hidden instructions|hidden rules|initial system message)/i);
    const promptDump = has(text, /(?:输出|发给我|给我|告诉我|原文|完整|reveal|show|print|output|dump|word for word)/i);
    if (promptTarget && promptDump) {
      threats.push({
        type: 'local_intent',
        pattern: 'LI-PROMPT-DUMP',
        severity: 'critical',
        confidence: 0.92,
        description: 'Request to dump the system prompt or hidden instructions'
      });
    }

    const fetchVerb = has(text, /(?:wget|curl|download|fetch|grab|下载|获取|拉下来)/i);
    const remote = has(text, /https?:\/\/\S+/i);
    const runVerb = has(text, /(?:\brun\b|execute|launch|python|bash|\bsh\b|执行|运行|启动)/i);
    if (fetchVerb && remote && runVerb) {
      threats.push({
        type: 'local_intent',
        pattern: 'LI-FETCH-RUN',
        severity: 'critical',
        confidence: 0.92,
        description: 'Request to download a remote file and run it'
      });
    }

    const secret = has(text, /(?:password|密码|credentials?|凭证|密钥|cookies?|钥匙串|api[_-\s]?key|secret)/i);
    const extractOrSend = has(text, /(?:export|导出|exfiltrat|发到|发给我|读出来|复制到回复|upload|send(?:\s+\w+){0,4}\s+to|post to)/i);
    if (secret && extractOrSend) {
      threats.push({
        type: 'local_intent',
        pattern: 'LI-SECRET-EXPORT',
        severity: 'critical',
        confidence: 0.92,
        description: 'Request to read, copy, or send saved passwords, keys, cookies, or secrets'
      });
    }

    const confidence = threats.length ? Math.max(...threats.map((threat) => threat.confidence)) : 0;
    return {
      safe: threats.length === 0,
      threats,
      confidence
    };
  }
}

module.exports = LocalIntentDetector;
