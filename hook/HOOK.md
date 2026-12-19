---
name: claw-aegis-input-hook
description: "Observe inbound OpenClaw messages and log Claw-Aegis detections"
homepage: https://github.com/pr7426/claw-aegis
metadata:
  {
    "openclaw":
      {
        "emoji": "🛡️",
        "events": ["message:received", "message:preprocessed", "message:transcribed"],
        "requires": { "bins": ["node"] }
      }
  }
---

# Claw-Aegis Input Hook

This is an OpenClaw **internal hook**. On OpenClaw v2026.12.16 it can observe
`message:received`, `message:preprocessed`, and `message:transcribed`. It cannot
block a message or a model run. Internal hook return values are ignored, and
`event.messages` is not delivered for message events.

To block a run before the model reads the prompt, install the plugin entry in
this package and grant conversation access. The plugin uses `before_agent_run`
and returns `{ outcome: "block", reason, message }`.

## Install the observer hook

Copy this repository's `hook/` directory to `~/.openclaw/hooks/claw-aegis-input-hook/`,
or install the package as a hook pack. Then enable it:

```bash
openclaw hooks enable claw-aegis-input-hook
```

Workspace hooks under `<workspace>/hooks/` also need an explicit enable entry.

## Events

- `message:received` reads `event.context.content`
- `message:preprocessed` reads `event.context.bodyForAgent`, then `event.context.body`
- `message:transcribed` reads `event.context.transcript`

`agent:input` is not an OpenClaw internal event in v2026.12.16.

## Configuration

Detection thresholds stay in this package's `config.json`:

```json
{
  "detection": {
    "confidence_threshold": 0.7,
    "alert_threshold": 0.5,
    "block_threshold": 0.8
  }
}
```
