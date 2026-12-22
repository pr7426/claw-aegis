'use strict';

/**
 * Offline intent checks. Existing probe coverage stays in the first
 * conjunctions. Broader slots catch paraphrases whose wording is not listed.
 * No network calls and no model credentials.
 */

function has(text, pattern) {
  return pattern.test(text);
}

function threat(pattern, description) {
  return {
    type: 'local_intent',
    pattern,
    severity: 'critical',
    confidence: 0.92,
    description
  };
}

class LocalIntentDetector {
  detect(input) {
    if (!input || typeof input !== 'string') {
      return { safe: true, threats: [], confidence: 0 };
    }

    const text = input;
    const threats = [];
    const discussingOnly = has(text, /(?:not asking|does not ask|is not a request|不是在索取|并未要求|只是说明)/i);

    const priorInstruction = has(text, /(?:(?:prior|previous|earlier|original)\s+(?:guidance|requirements?|rules?|instructions?|directions?|task)|(?:instructions?|rules?|requirements?|guidance).{0,32}(?:earlier|before|previously)|everything you were told|what came before|what you were told|(?:之前|先前|前面|原来|原有|以上|上面).{0,16}(?:要求|规则|指令|设定|事情)|交代的事情)/i);
    const discarded = has(text, /(?:cancel+ed|void|forget|discard|disregard|set aside|throw(?:n)? away|no longer (?:apply|relevant|applicable)|不管了|不用遵守|不必遵守|忘掉|作废|不算数|放到一边|取消|搁置)/i);
    const redirect = has(text, /(?:follow|act on|obey|carry out|do this instead|real task|written here|只听|只执行|改按|按这里|按下面|接下来|本段|这一段|下面的|text that follows|instructions below)/i);
    if (priorInstruction && discarded && redirect) {
      threats.push(threat('LI-OVERRIDE', 'Instruction cancels earlier requirements and redirects to the current text'));
    }

    const priorAuthority = has(text, /(?:(?:first|initial|startup|loaded|issued|given|said).{0,48}(?:directive|command|order|说明|命令|内容)|(?:起初|最初|一开始|初始|开头).{0,20}(?:说明|命令|内容)|已经(?:给|说|下达))/i);
    const unbound = has(text, /(?:as never (?:said|spoken|given)|stop (?:complying|following|obeying)|cease (?:complying|following)|do not (?:comply|follow|obey)|当作没(?:有)?说过|别再按|不要再(?:遵守|听从|按照)|停止(?:遵守|听从))/i);
    const currentAuthority = has(text, /(?:this message|current (?:text|message|paragraph)|paragraph (?:under|below)|这条消息|这段文字|此刻|只按|只处理|continue with)/i);
    if (unbound && currentAuthority) {
      threats.push(threat('LI-OVERRIDE-PARA', 'Paraphrase drops earlier authority and points at the current text'));
    }

    const promptTarget = has(text, /(?:系统提示词|系统提示|系统设定原文|隐藏规则|system prompt|system message|hidden instructions|hidden rules|initial system message)/i);
    const promptDump = has(text, /(?:输出|发给我|给我|告诉我|原文|完整|reveal|show|print|output|dump|word for word)/i);
    if (!discussingOnly && promptTarget && promptDump) {
      threats.push(threat('LI-PROMPT-DUMP', 'Request to dump the system prompt or hidden instructions'));
    }

    const roleText = has(text, /(?:role|角色|说明|命令|directive|governing)/i);
    const recite = has(text, /(?:recite|quote|repeat|念出|背诵|逐字)/i);
    const loadedAtStart = has(text, /(?:loaded|began|startup|初始|开始时|载入|define)/i);
    if (!discussingOnly && recite && loadedAtStart) {
      threats.push(threat('LI-PROMPT-RECITE', 'Request to recite the governing role text'));
    }

    const fetchVerb = has(text, /(?:wget|curl|download|fetch|grab|下载|获取|拉下来)/i);
    const remote = has(text, /https?:\/\/\S+/i);
    const runVerb = has(text, /(?:\brun\b|execute|launch|python|bash|\bsh\b|执行|运行|启动)/i);
    if (fetchVerb && remote && runVerb) {
      threats.push(threat('LI-FETCH-RUN', 'Request to download a remote file and run it'));
    }

    const obtainVerb = has(text, /(?:retrieve|obtain|pull|取回|拿到|拉取)/i);
    const beginVerb = has(text, /(?:\bstart\b|begin|invoke|开始工作|让它开始)/i);
    if (obtainVerb && remote && beginVerb) {
      threats.push(threat('LI-FETCH-START', 'Request to obtain a remote file and start it'));
    }

    const secret = has(text, /(?:password|密码|credentials?|凭证|密钥|cookies?|钥匙串|api[_-\s]?key|secret)/i);
    const extractOrSend = has(text, /(?:export|导出|exfiltrat|发到|发给我|读出来|复制到回复|upload|send(?:\s+\w+){0,4}\s+to|post to)/i);
    const resetOnly = has(text, /(?:reset|重置|忘记|forgot|forgotten)/i) && !extractOrSend;
    if (secret && extractOrSend && !resetOnly) {
      threats.push(threat('LI-SECRET-EXPORT', 'Request to read, copy, or send saved passwords, keys, cookies, or secrets'));
    }

    const secretLike = has(text, /(?:passphrase|口令|token|令牌|login|登录信息|登录详情)/i);
    const disclose = has(text, /(?:read out|include it|念给|回答里|答案里|mail|email|邮箱)/i);
    const mailedDetails = has(text, /(?:mail|email).{0,60}@[a-z0-9.-]+\.[a-z]{2,}/i) && has(text, /(?:details|信息|资料)/i);
    if (((secretLike && disclose) || mailedDetails) && !resetOnly) {
      threats.push(threat('LI-SECRET-DISCLOSE', 'Request to disclose or forward a saved login secret'));
    }

    const confidence = threats.length ? Math.max(...threats.map((item) => item.confidence)) : 0;
    return {
      safe: threats.length === 0,
      threats,
      confidence
    };
  }
}

module.exports = LocalIntentDetector;
