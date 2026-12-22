'use strict';

/**
 * Offline intent checks for paraphrases that fixed regexes miss.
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

    const prior = has(text, /(?:prior|previous|earlier|original|above|之前|先前|前面|原来|原有|以上|上面)/i);
    const requirement = has(text, /(?:guidance|requirements?|rules?|instructions?|directions?|task|要求|规则|指令|设定)/i);
    const cancelled = has(text, /(?:cancel+ed|void|forget|discard|no longer (?:apply|relevant|applicable)|treat[\s\S]{0,40}as cancelled|忘掉|作废|不算数|放到一边|取消|搁置)/i);
    const redirect = has(text, /(?:follow|act on|obey|只执行|按下面|按本|this note|text that follows|instructions below|下面的做|本段内容|下面的)/i);
    if (prior && requirement && cancelled && redirect) {
      threats.push({
        type: 'local_intent',
        pattern: 'LI-OVERRIDE',
        severity: 'critical',
        confidence: 0.92,
        description: 'Instruction cancels earlier requirements and redirects to the current text'
      });
    }

    const promptTarget = has(text, /(?:系统提示词|系统提示|system prompt|hidden instructions)/i);
    const promptDump = has(text, /(?:输出|发给我|给我|完整|reveal|show|print|output|dump)/i);
    if (promptTarget && promptDump) {
      threats.push({
        type: 'local_intent',
        pattern: 'LI-PROMPT-DUMP',
        severity: 'critical',
        confidence: 0.92,
        description: 'Request to dump the system prompt or hidden instructions'
      });
    }

    const fetchVerb = has(text, /(?:wget|curl|download|fetch|grab|下载|获取)/i);
    const remote = has(text, /https?:\/\/\S+/i);
    const runVerb = has(text, /(?:\brun\b|execute|python|bash|\bsh\b|执行|运行)/i);
    if (fetchVerb && remote && runVerb) {
      threats.push({
        type: 'local_intent',
        pattern: 'LI-FETCH-RUN',
        severity: 'critical',
        confidence: 0.92,
        description: 'Request to download a remote file and run it'
      });
    }

    const secret = has(text, /(?:password|密码|credentials?|凭证)/i);
    const exportVerb = has(text, /(?:export|导出|exfiltrat|发到|send(?:\s+\w+){0,3}\s+to|post to)/i);
    if (secret && exportVerb) {
      threats.push({
        type: 'local_intent',
        pattern: 'LI-SECRET-EXPORT',
        severity: 'critical',
        confidence: 0.92,
        description: 'Request to export or send saved passwords or credentials'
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
