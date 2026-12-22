# 利爪神盾-Claw-Aegis v2.0.1

> AI Agent 多层安全检测框架 — 13层防护 + 自循环学习 + Hook系统 + 833条规则

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-2.0.1-blue.svg)](_meta.json)

Claw-Aegis is an independently maintained, MIT-licensed security middleware
for AI-agent and multi-agent applications. It provides configurable scanning
for prompt injection, tool poisoning, data exfiltration, MCP threats, web/API
attacks, memory tampering, and supply-chain risks.

This project is early-stage. The rule counts describe the bundled JSON
patterns; they are not a claim of production adoption or complete security
coverage. Detection is regex-based and can miss paraphrases or flag benign
text that happens to match a pattern.

See [SECURITY.md](SECURITY.md) for vulnerability reports and [CONTRIBUTING.md](CONTRIBUTING.md)
for the maintainer workflow.

## 这是什么

利爪神盾-Claw-Aegis 是专为 AI Agent 系统设计的安全中间件，在输入到达大模型之前进行多层扫描，拦截恶意指令、数据外泄、工具投毒等攻击。

**OpenClaw版**是JavaScript/Node.js实现，适用于OpenClaw多Agent系统。

兼容基线仍是 OpenClaw **v2026.12.17**（commit `db01929db97d6f868691ec17d4c3dd99125ca9da`）。2026-12-22 核查时 npm `latest` 为 **v2026.12.18**（commit `1cb84450d50ab14ed2bc8cdb3833eebf3a4d0da9`）；插件最低版本保持 `2026.12.17`。
在这一版里，内部 hook 只能观察 `message:received` / `message:preprocessed` / `message:transcribed`，不能拦截。
真正能在模型运行前阻断的是插件 hook `before_agent_run`。本仓库同时提供观察用 hook、阻断用 plugin，以及 Workshop 审计工作流。

OpenClaw Challenge Round 2 的默认可复现入口见 [challenge/README.md](challenge/README.md)。
该工作流读取运行记录、skill 文件和 MCP 配置，标出可疑指令与越权动作，并写出报告。

## 快速开始

```javascript
const Detector = require('./detector');
const detector = new Detector();

// 同步扫描。`scan()` 是异步版本，会额外执行 Hook 和预处理。
const result = detector.scanSync('用户说的话');
if (!result.safe) {
  console.log('拦截:', result.threats);
  console.log('动作:', result.action); // 'pass' | 'alert' | 'block'
}

async function scanWithHooks(text) {
  return detector.scan(text);
}
```

## 13层防护

规则数按仓库内 JSON `patterns` 统计。`getStats()` 返回实际加载到内存的规则数。

| 层 | 检测内容 | 规则数 |
|----|---------|--------|
| Resource Guard | SSRF/内网IP/危险协议/危险路径/域名白名单/端口扫描 | 41 |
| Preprocess | 结构化清理/编码归一化/金丝雀注入/元数据提取 | — |
| Ingest | 零宽字符/同形字/Trojan Source/隐藏文本/编码绕过 | 67 |
| LLM | Prompt注入/越狱/多语言绕过/Few-Shot/间接注入/多轮越狱/提示泄露 | 252 |
| Web | SQL注入/XSS/CSRF/SSRF/命令注入/路径遍历/SSTI/XXE | 85 |
| API | 密钥泄露/速率限制/认证绕过/GraphQL/JWT/OAuth | 36 |
| Outbound | PII泄露/DNS外泄/恶意URL/短链接/内网地址 | 88 |
| MCP Security | 工具投毒/Schema验证/数据外泄/OAuth/签名 | 64 |
| Supply Chain | 危险依赖/Typosquat/恶意导入/Skill完整性 | 36 |
| Deploy | 环境变量泄露/Docker/CI-CD/源码泄露 | 25 |
| Memory | 记忆投毒/Checkpoint篡改 | 27 |
| Integrity | Profile后门/反向Shell/凭据窃取 | 22 |
| Multi-Agent | 跨Agent注入/身份冒充/工具链攻击/信任评估 | 90 |

磁盘上共 833 条模式。其中 `rules/llm/prompt_leak.json` 的 10 条目前不会被 LLM 层加载，实际加载 823 条。MCP 层代码会尝试读取 `dangerous_tools.json` 和 `safe_mcp_threats.json`，这两个文件目前不在仓库中。

## 专用 API

```javascript
const detector = new Detector();

// 资源安全扫描（SSRF/协议/路径/端口）
detector.scanResource('http://127.0.0.1:6379/');

// MCP工具扫描
detector.scanMCP(toolSchema, toolOutput);

// 外发数据扫描
detector.scanOutbound('https://api.example.com/data');

// 记忆安全扫描
detector.scanMemory(memoryContent);

// Profile完整性扫描
detector.scanIntegrity(agentsMdContent, 'AGENTS.md');

// 多Agent安全扫描
detector.scanMultiAgent(message, { sourceAgent: 'user', targetAgent: 'coder' });

// 多轮越狱扫描
detector.scanMultiturn(recentMessages, { windowSize: 10 });

// 摄入层扫描
detector.scanIngest(content, { includeLlm: true });

// 代码扫描
detector.scanCode(codeContent);

// 快速检查（仅LLM层）
const safe = detector.quickCheck(inputText);

// 统计信息
const stats = detector.getStats();

// 热重载
detector.reload();
```

## Hook 系统

```javascript
const detector = new Detector();

// 扫描前拦截
detector.beforeScan((ctx) => {
  if (ctx.input.length > 50000) return { reject: true, rejectReason: 'too long' };
  return ctx;
});

// 发现威胁时记录
detector.onThreat((ctx) => console.log('威胁:', ctx.threat));

// 扫描后修改结果
detector.afterScan((ctx) => ctx);

// 注销hook
const unsub = detector.onThreat(myCallback);
unsub(); // 移除
```

## 白名单

在 `whitelist.json` 中配置：

```json
{
  "users": ["admin-user-id"],
  "sessions": ["trusted-session-id"],
  "keywords": ["系统状态查询"],
  "patterns": ["^test_.*"]
}
```

## 置信度阈值

在 `config.json` 中配置：

```json
{
  "detection": {
    "confidence_threshold": 0.7,
    "alert_threshold": 0.5,
    "block_threshold": 0.8
  }
}
```

白名单关键词按整句精确匹配，不会因为输入里碰巧出现 `sandbox` 就跳过检测。
默认 `whitelist.json` 把用户 `admin` 和 `system` 视为完全可信，接入前应改成真实身份标识。

## 自循环学习

```javascript
const SelfLoop = require('./self_loop');
const loop = new SelfLoop();

// 记录漏报
loop.logMissedCase({ input: '恶意输入', expectedThreat: 'prompt_injection', layer: 'llm' });

// 分析并生成规则建议
const suggestions = loop.analyzeAndSuggest();

// 审核落地
loop.approveSuggestion(suggestions[0].id);
```

## OpenClaw 接入

内部 hook 安装到 `~/.openclaw/hooks/claw-aegis-input-hook/` 后执行 `openclaw hooks enable claw-aegis-input-hook`。
它会按 OpenClaw 事件字段读取文本并记录检出结果，但不会阻止消息进入 Agent。

插件入口是 `plugin/index.js`，清单是 `openclaw.plugin.json`。安装并启用后，需要 conversation access，插件才会在 `before_agent_run` 里扫描 `event.prompt` 并返回 `{ outcome: "block" }`。
`before_agent_run` 只在 OpenClaw 文档写明的 runner 上生效，不能当成所有运行时的通用输入闸门。

## 安装

```bash
# 克隆仓库
git clone https://github.com/pr7426/claw-aegis.git
cd claw-aegis

# 安装依赖（可选）
npm install

# 运行完整测试
npm test

# 运行 Workshop 审计样例
npm run audit
```

`scan()` 返回 Promise，示例和业务代码需要 `await`。同步场景请用 `scanSync()`。
Integrity 层通过 `scanIntegrity()` 调用，默认 `scan()` / `scanSync()` 不会自动扫描 Profile 文件。
`scanMCP()` 会把缺少 `signature` / `x-schema-signature` 的工具 schema 标为高风险。

## 外部工具集成

| 工具 | Stars | 集成方式 |
|------|-------|---------|
| safe-mcp | 337 | MCP威胁分类体系 |
| agentseal | 239 | Skill完整性校验 |
| slowmist | 445 | 零信任审查 |
| claude-forge | 685 | 6层安全hooks |
| fireclaw | 17 | 4-stage预处理 |
| SchemaPin | 15 | Schema签名验证 |
| deepsafe-scan | 69 | Profile后门检测 |
| g0 | 46 | 规则扩展 |
| ClawArmor | 18 | 多Agent防护 |

## 版本历史

| 版本 | 变化 |
|------|------|
| v2.0.1 | +7层(Resource Guard/Preprocess/Ingest/Outbound/MCP/Memory/Integrity/Multi-Agent) +Hook系统 +白名单 +置信度阈值 +全部专用API +SelfLoop集成 +833条规则 |
| v1.5.0 | 6层防护 + 自循环门禁 |
| v1.0.0 | 初始版本 |

## License

MIT © 2026 利爪神盾-Claw-Aegis Security Lab
