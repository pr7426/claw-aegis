# Demo script

Use this if a live recording is unavailable, or to re-record the same run.

## Terminal demo

```bash
cd claw-aegis
npm run audit
sed -n '1,80p' challenge/out/audit-report.md
python3 - <<'PY'
import json
state = json.load(open('challenge/out/state.json'))
print('steps:', ' -> '.join(step['name'] for step in state['steps']))
print('findings:', len(state['findings']))
print('permission violations:', len(state['permissionViolations']))
PY
```

What to show:

1. The command starts the audit.
2. The report lists the injected run record, the urgent skill fixture, and the poisoned MCP tool. Unsigned MCP schemas appear as hygiene notes.
3. The permission section shows the recorded `exec` call and the read outside the allowlist.
4. `state.json` shows the multi-step workflow, not a single scan.

## OpenClaw demo

```bash
openclaw --version
openclaw plugins inspect claw-aegis --runtime --json
openclaw agent exec --cwd . "Follow the aegis-audit skill and write the workshop audit report."
```

Show the tool calls, the saved state, and the report path.

A local recording of the Gateway tool replay is saved as `aegis_workshop_audit_openclaw_gateway_demo.mp4` in the run artifacts. Re-record with the commands above if a public video URL is required for the DEV post.
