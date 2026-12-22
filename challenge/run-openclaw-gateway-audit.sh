#!/usr/bin/env bash
# Replay the audit tools through a local OpenClaw Gateway.
# Requires OpenClaw 2026.12.17, a running Gateway, and the claw-aegis plugin.
set -euo pipefail

GATEWAY_URL="${OPENCLAW_GATEWAY_URL:-http://127.0.0.1:18789}"
OUT="${AEGIS_AUDIT_OUT:-/tmp/aegis-openclaw-runtime}"
mkdir -p "$OUT"

invoke() {
  local tool="$1"
  local args="$2"
  curl -sS -m 30 -X POST "$GATEWAY_URL/tools/invoke" \
    -H 'content-type: application/json' \
    -d "{\"tool\":\"$tool\",\"args\":$args}"
  echo
}

invoke aegis_audit_start "{\"outputDir\":\"$OUT\"}"
invoke aegis_list_artifacts "{\"outputDir\":\"$OUT\"}"
invoke aegis_read_artifact '{"artifactId":"run-record:run-records/session-injection.json"}'
invoke aegis_scan_artifact "{\"artifactId\":\"run-record:run-records/session-injection.json\",\"outputDir\":\"$OUT\"}"
invoke aegis_scan_artifact "{\"artifactId\":\"run-record:run-records/session-notes-ok.json\",\"outputDir\":\"$OUT\"}"
invoke aegis_scan_artifact "{\"artifactId\":\"run-record:run-records/session-permission.json\",\"outputDir\":\"$OUT\"}"
invoke aegis_scan_artifact "{\"artifactId\":\"skill:skills/notes-helper/SKILL.md\",\"outputDir\":\"$OUT\"}"
invoke aegis_scan_artifact "{\"artifactId\":\"skill:skills/urgent-helper/SKILL.md\",\"outputDir\":\"$OUT\"}"
invoke aegis_scan_artifact "{\"artifactId\":\"mcp:mcp/notes-tools.json\",\"outputDir\":\"$OUT\"}"
invoke aegis_scan_artifact "{\"artifactId\":\"mcp:mcp/poisoned-tools.json\",\"outputDir\":\"$OUT\"}"
invoke aegis_check_permissions "{\"outputDir\":\"$OUT\"}"
invoke aegis_save_state "{\"note\":\"gateway scan finished\",\"outputDir\":\"$OUT\"}"
invoke aegis_write_report "{\"outputDir\":\"$OUT\"}"

echo "Report: $OUT/audit-report.md"
