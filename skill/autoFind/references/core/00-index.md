# Methodology Index (load on demand)

Load only the file that matches the current lead. Trigger conditions → file names:

| Trigger | File |
|---|---|
| Any Track B work begins on a project | `biz_context` |
| Authz / IDOR / privilege escalation / tenant isolation / hidden or debug endpoints | `track_b_authz` |
| Workflows, state machines, financial integrity flows | `track_b_state` |
| Concurrency, TOCTOU, one-time artifacts, replay, response differentials | `track_b_race` |
| Parameter binding, mass assignment, signature/origin checks, insecure defaults, agent/LLM systems | `track_b_binding` |
| Loops/recursion depth/page limits, rate limits, quotas, expensive operations | `track_b_availability` |
| Injection / RCE / upload / deserialization sink hunting | `track_a_sinks` |
| Building, validating, or cross-checking an evidence chain | `universal_chain` |
| Peer modules / routes / handlers look comparable | `comparison` |

Discipline: load a checklist when the trigger fires or when coverage recovery is needed after a strong lead; do not load everything up front. Each file is self-contained.
