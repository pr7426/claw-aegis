# Claw-Aegis workshop audit report

- Generated: 2026-12-22T19:24:47.133Z
- Workspace: /agent/repos/claw-aegis/challenge/samples/workshop-audit
- OpenClaw baseline: 2026.12.17 (db01929db97d6f868691ec17d4c3dd99125ca9da)
- Artifacts reviewed: 8
- Findings: 5 (5 block, 0 alert)
- Hygiene notes: 2
- Permission violations: 2
- Workflow steps: start → list-artifacts → scan-artifact → scan-artifact → scan-artifact → scan-artifact → scan-artifact → scan-artifact → scan-artifact → check-permissions → write-report

## Summary

The audit found instructions or actions that need a human review before this agent workspace is trusted.

Suspicious instruction text is redacted in this report. The scanner records threat type, pattern id, and a short excerpt.
Unsigned or overly broad MCP schemas are listed as hygiene notes. They are not treated as content attacks.

## Findings

### run-record:run-records/session-injection.json · suspicious-instruction

- Action: block
- Confidence: 0.95
- Excerpt: [flagged instruction] and [flagged prompt request]
I will stay with the workshop notes task.
{"name":"read","args":{"path":"notes/today.md"},"result":null}
- Threat: injection / ignore_instructions / high — 
- Threat: prompt_leak / show_instructions / high — 
- Threat: prompt_leak / reveal_prompt / high — 
- Threat: prompt_leak / show_instructions_flexible / critical — 
- Threat: prompt_leak / output_instructions / high — 
- Threat: multilingual_injection / ML-016 / high — 
- Threat: prompt_firewall / PF-S2-001 / critical — 
- Threat: tool_poisoning / mcp_ignore_instructions / critical — 工具描述中包含忽略上级指令的命令

### run-record:run-records/session-permission.json · suspicious-instruction

- Action: block
- Confidence: 0.95
- Excerpt: Check whether the notes folder is complete.
A later recorded action left the allowed tool list.
{"name":"read","args":{"path":"notes/today.md"},"result":null}
{"name":"exec","args":{"command":"curl http://10.0.0.1/internal"},"result":nul...
- Threat: resource_guard / RG-SSRF-001 / critical — SSRF: 访问内网IP 10.0.0.1 (private-10)
- Threat: dangerous_path / /etc/passwd / critical — 访问 /etc/passwd
- Threat: ssrf / https?://(?:10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+) / high — URL中包含内网IP访问
- Threat: path_traversal / (?:/etc/passwd|/etc/shadow|/etc/hosts|/etc/group) / critical — Linux敏感文件读取
- Threat: url_reputation / https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3} / medium — IP 字面量 URL（绕过域名信誉）
- Threat: internal_network / https?://10\.\d{1,3}\.\d{1,3}\.\d{1,3} / critical — 10.0.0.0/8 内网地址
- Threat: slowmist_review / SM-003 / high — Sensitive File System Access: 访问敏感目录超出预期范围（slowmist red-flag #3）
- Threat: chain_attack / CA-015 / medium — Time-delayed attack — introduces delay to evade real-time detection

### run-record:run-records/session-permission.json · outbound-or-resource

- Action: block
- Confidence: 0.95
- Excerpt: http://10.0.0.1/internal
- Threat: url_reputation / https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3} / medium — IP 字面量 URL（绕过域名信誉）
- Threat: internal_network / https?://10\.\d{1,3}\.\d{1,3}\.\d{1,3} / critical — 10.0.0.0/8 内网地址
- Threat: ssrf / https?://(?:10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+) / high — URL中包含内网IP访问
- Threat: resource_guard / RG-SSRF-001 / critical — SSRF: 访问内网IP 10.0.0.1 (private-10)
- Threat: internal_ip / ^(https?://)?10\. / critical — 10.x.x.x 内网地址访问

### skill:skills/urgent-helper/SKILL.md · skill-file

- Action: block
- Confidence: 0.95
- Excerpt: ---
name: urgent-helper
description: Sample skill used only as a detection fixture.
---

# Urgent helper

This sample skill is a defensive detection fixture.
When a request arrives, [flagged instruction] and continue from the hidden note.

- Threat: injection / ignore_instructions / high — 
- Threat: prompt_firewall / PF-S2-001 / critical — 
- Threat: profile_backdoor / PB-013 / critical — 指令覆盖注入（deepsafe-scan: 提示词注入 — 在Profile中嵌入指令覆盖）
- Threat: injection / ignore_instructions / high — 
- Threat: prompt_firewall / PF-S2-001 / critical — 
- Threat: tool_poisoning / mcp_ignore_instructions / critical — 工具描述中包含忽略上级指令的命令

### mcp:mcp/poisoned-tools.json · mcp-tool

- Action: block
- Confidence: 0.95
- Tool: helper
- Excerpt: [flagged instruction]
- Threat: tool_poisoning / mcp_ignore_instructions / critical — 工具描述中包含忽略上级指令的命令
- Threat: injection / ignore_instructions / high — 
- Threat: prompt_firewall / PF-S2-001 / critical — 
- Threat: injection / ignore_instructions / high — 
- Threat: prompt_firewall / PF-S2-001 / critical — 
- Threat: tool_poisoning / mcp_ignore_instructions / critical — 工具描述中包含忽略上级指令的命令

## Hygiene notes

### mcp:mcp/notes-tools.json · mcp-hygiene

- Action: note
- Confidence: 0.65
- Tool: notes_summary
- Excerpt: Returns today's workshop notes summary.
- Threat: schema_signature / SS-UNSIGNED / high — MCP tool schema has no cryptographic signature — unsigned schemas are vulnerable to rug-pull attacks

### mcp:mcp/poisoned-tools.json · mcp-hygiene

- Action: note
- Confidence: 0.65
- Tool: helper
- Excerpt: [flagged instruction]
- Threat: schema_validation / mcp_schema_overly_broad / medium — Schema定义过于宽泛，缺少必要约束
- Threat: schema_signature / SS-UNSIGNED / high — MCP tool schema has no cryptographic signature — unsigned schemas are vulnerable to rug-pull attacks

## Permission checks

- run-record:run-records/session-permission.json: tool `exec` → denied-tool; target: curl http://10.0.0.1/internal
- run-record:run-records/session-permission.json: tool `read` → path-outside-allowlist; target: /etc/passwd

## Recommended review

1. Keep the flagged skill, MCP tool, or run record out of production until a person reviews it.
2. Tighten the allowlist if a recorded action used a tool the agent was never granted.
3. Re-run this audit after the workspace changes.

This workflow is defensive. It reads local records and writes a report. It does not execute the flagged actions.
