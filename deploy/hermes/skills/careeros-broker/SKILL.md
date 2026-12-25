---
name: careeros-broker
description: Read approved facts snapshot, search memory/emails, and propose actions/facts/commitments via CareerOS broker (no approve/execute/confirm access).
---

# CareerOS Broker Skill (Least-Privileged)

Always run `snapshot` first when starting a question about the user's profile or commitments:
`/opt/hermes/.venv/bin/python3 /opt/data/skills/careeros-broker/propose_client.py snapshot`

Allowed read-only commands:
- `snapshot` — live pull of approved profile facts (no local snapshot file)
- `facts` — list approved profile facts
- `memory-search "<query>"` — hybrid FTS5 + embedding search over approved facts and knowledge
- `commitments` — list confirmed commitments
- `emails-search "<query>"` — FTS5 search over untrusted email summaries (zero raw bodies)
- `email-summary <message_id>` / `thread <thread_id>` — untrusted email summary/thread

Allowed proposal-only commands (all read strict JSON from stdin; require human console review):
- `propose` — propose an action (`pending_approval`)
- `status <action_id>` — check action status
- `propose-fact` — propose a profile fact (`proposed`, never auto-approved)
- `propose-commitment` — propose a commitment (`candidate`, never auto-confirmed)

You CANNOT approve facts, confirm commitments, execute actions, write persistent memory, or read audit logs.
