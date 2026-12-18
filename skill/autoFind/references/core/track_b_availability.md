# Track B — Resource Exhaustion / Halting / Quota Prompts

Both classes here share one root cause: a missing resource constraint (termination guarantee or frequency limit), not a missing permission. Verify with bounded amplification — prove the multiplication factor, never exhaust the shared environment.

## Malicious logic loop (BL-HALT)

- Loop/recursion bounds taken from user input without validation: page size, batch count, retry attempts, iteration counts, export row limits — extreme values (2^31-1) force worst-case paths.
- Recursive parsers/handlers without depth limits: nested JSON/XML/GraphQL, self-referential structures, recursive entity expansion (billion laughs) — kilobytes of input exhausting stack or memory.
- Unreachable exit conditions: counters that never reach terminal values, flags that never flip, pointers cycling.
- Hidden triggers: conditional paths (date-based, undocumented parameters) that fire privileged routines without authorization — probe for gating absence, not just loop bounds.
- ReDoS as a subcase: regex engines are execution boundaries — attacker-controlled input
reaching backtracking regexes with catastrophic patterns (nested quantifiers,
overlapping alternations). The regex itself is the sink.
- Workflow loops: step sequences that re-trigger themselves (webhook → process → webhook), agent loops without step/cost bounds, retry storms without backoff ceilings.
- Chain shape: `entry(extreme/nested input)` → `guard(termination/depth/bound validation, missing)` → `sink(exhausting operation)` → `impact(resource exhaustion or crash)`.

## Resource quota violation (BL-QUOTA)

- Expensive operations without per-actor rate limits or quotas: export, report generation, AI/LLM inference, email/SMS sending, file conversion, batch jobs.
- Peer comparison on throttling: rate limiting present on some sibling paths but not others (compare middleware coverage across routes serving similar operations).
- Quota scoping gaps: counted per user but not per tenant / per API key / per IP; account recreation resets quota below the abuse value (free-tier re-arm).
- AI token abuse: unbounded prompt/completion sizes, unbounded tool-call loops, missing per-user token or cost quotas — DoS through the model bill.
- Boundary vs BL-INSECURE-DEFAULT: quota logic **missing** is BL-QUOTA; a throttle that exists but ships with an unsafe default value is BL-INSECURE-DEFAULT.
- Chain shape: `entry(burst or oversized requests)` → `guard(rate/quota limit, missing)` → `sink(expensive operation)` → `impact(exhaustion or cost)`.
