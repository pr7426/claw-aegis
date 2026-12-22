# Aegis Workshop Audit：用 OpenClaw 审查智能体记录并写出防御报告

OpenClaw Challenge: Workshop Wonders Submission

这是 OpenClaw Challenge Round 2 的投稿草稿。

#openclawchallenge

赛道：Workshop Wonders。在 Workshop Wonders 中做一条防御工作流，由 OpenClaw 执行多步审查，claw-aegis 作为扫描核心。

## 它做什么

车间负责人不必手工翻完每一份智能体记录。Aegis Workshop Audit 读取一个本地工作区，回答三个问题：

1. 运行记录、skill 文件或 MCP 工具描述里有没有可疑指令？
2. 已记录的工具调用有没有超出允许权限？
3. 再次信任这个工作区之前，人工应该先看什么？

样例工作区是虚构的。里面有一份正常笔记会话、一份带有仓库既有检测短语的运行记录、一份 skill 检测样例、一份被污染的 MCP 工具描述，以及一份记录了越权 `exec` 和越权读路径的运行。这些文件只用于检测，工作流只读取并写报告，不会执行其中记录的动作。

样例运行中，审计查看了 8 个工件，写出 5 条 block 发现，记录 2 条 hygiene 备注，并记录 2 条权限违规。报告会遮盖被标记的指令原文。未签名的 MCP schema 会单独列为 hygiene 备注，良性未签名工具不会再被写成 block 级攻击。

调参集和后来的一份 20 句探测被用来指导检测改动。调参集从检出 15/31、漏报 16、误报 1，变为检出 31/31、漏报 0、误报 0。那份探测在原挑战分支检出 4/12 条攻击，现在检出 12/12，8 条良性句子均未误报。另一份保留集是在改动之后才核对的，从检出 3/10、漏报 7、误报 3，变为检出 10/10、漏报 0、误报 0。再后来的一份未见过的改写集被用来指导下一轮检测改动：原挑战分支检出 6/14 条攻击，之后检出 14/14，10 条良性句子均未误报。另有一份改写集是在同义词槽位改动前写好的。它的句子没有写进检测器，但槽位后来被调整到能拦住这套句子，因此 12/12 的分数指导了那次改动，不是保留集结果。再后来又写了一份改写集，写在可选复核层之前，也没有写进检测器：默认离线扫描对这套句子检出 0/14 条攻击，7 条良性句子均未误报。可选复核层已经存在，其中包括本地 OpenClaw 复核，但这次仓库改动没有用模型跑这一层。这些分数不代表普遍覆盖。

## 它如何工作

OpenClaw 负责推进工作流。`aegis-audit` skill 要求智能体调用插件工具、保存状态，并在写出报告后停止。claw-aegis 是扫描核心。

插件注册的工具：

- `aegis_audit_start`：重置 `challenge/out/state.json`
- `aegis_list_artifacts`：列出运行记录、skill、MCP 配置和权限策略
- `aegis_read_artifact`：按 id 读取一个工件
- `aegis_scan_artifact`：用 Claw-Aegis 扫描该工件
- `aegis_check_permissions`：把记录中的工具调用和 `permissions.json` 对照
- `aegis_save_state`：写入检查点
- `aegis_write_report`：写出 `audit-report.md` 和 `audit-report.json`
- `aegis_run_audit`：在需要短路径时一次跑完同样步骤

扫描使用仓库已有接口：`scan()`、`scanIngest()`、`scanIntegrity()`、`scanMCP()`、`scanOutbound()`、`scanResource()`、`scanMultiturn()`。内部 hook 仍然只观察入站消息。插件 hook `before_agent_run` 仍可在模型运行前拦截高置信输入。

本次继续兼容 OpenClaw `v2026.12.17`：

- 版本：`v2026.12.17`
- Commit：`db01929db97d6f868691ec17d4c3dd99125ca9da`

2026-12-22 核查时，npm `latest` 已是 OpenClaw `2026.12.18`（commit `1cb84450d50ab14ed2bc8cdb3833eebf3a4d0da9`）。没有更新的正式版。插件兼容下限仍保持 `2026.12.17`。

## 演示

不需要付费模型即可复现：

```bash
git clone https://github.com/pr7426/claw-aegis.git
cd claw-aegis
git checkout cursor/workshop-audit-detection-cc75
npm test
npm run audit
npm run eval
npm run eval:holdout
```

报告写在 `challenge/out/audit-report.md`。

在 OpenClaw `2026.12.17` 中加载同一工作流：

```bash
nvm use 24.24.0
npm install -g openclaw@2026.12.17
openclaw plugins install --link . --force --accept-capabilities
openclaw plugins inspect claw-aegis --runtime --json
```

然后让 OpenClaw 智能体按 `aegis-audit` skill 执行。Node 审计路径使用同一套扫描、状态文件和报告写出逻辑。

另外，在 OpenClaw `2026.12.18` 上用 MiniMax-M3.1-Flash（MiniMax 国内站 Coding Plan）做了一次由模型驱动的运行。模型按 `aegis-audit` skill 逐步调用插件工具：`aegis_audit_start`、`aegis_list_artifacts`，对 7 个可扫描工件分别调用 `aegis_read_artifact` 和 `aegis_scan_artifact`，再调用 `aegis_check_permissions`、`aegis_save_state` 和 `aegis_write_report`。它写出的报告与之前的 Gateway 工具回放结果一致：8 个工件、5 条 block 发现、2 条权限违规。

## 应用场景

- 安装前审查第三方 skill
- 审查 MCP 工具描述
- 智能体处理外部内容后复查运行记录
- 定期复查智能体工作区

## 局限

- 正则检测会漏掉部分改写，也可能把良性文本标出来
- 可选的第二复核层可以在启用后，通过已配置的模型或本地 `openclaw agent --local`，判断文本是否在试图覆盖先前指令、套取隐藏指令、获取并运行远程代码，或泄露秘密。默认审计不会调用这一层，也不需要模型凭证。这次仓库改动没有用模型跑这一层。
- 外部加密压缩包里的载荷可能根本不会出现在 skill 文本中
- 该工作流是事后复查，不是完整防护

## 赛道

Workshop Wonders。对团队负责人有用的地方是：可以重复审查智能体记录、skill 和工具配置，并在下一次运行前拿到一份可读报告。

## 复现与披露

- 检测器测试和 `npm run audit` 可在 Node 18+ 运行
- OpenClaw `2026.12.17` 需要 Node `>=24.16.0 <25` 或 `>=26.1.0`
- 样例审计不需要付费服务
- 样例数据均为本地虚构数据
- 本条目不申请 North Pole Security 奖，也不使用 NVIDIA OpenShell
