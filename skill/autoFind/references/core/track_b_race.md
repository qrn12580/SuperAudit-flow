# Track B — Race Condition / Artifact Lifetime / Replay / Differential Oracle Prompts

## Race conditions and TOCTOU

- Identify check-then-act pairs: balance check → debit, coupon check → redeem, stock check → decrement, permission check → action, uniqueness check → insert, state check → transition.
- For each pair, determine whether check and act are atomic: single transaction with appropriate isolation, row lock, `SELECT ... FOR UPDATE`, atomic compare-and-swap, unique constraint, distributed lock.
- If not atomic, describe the interleaving that produces the illegal outcome (chain model: two chains sharing one `resource_ref`, each transfer(check) → guard(atomicity, missing) → sink(act)).
- Consider concurrent requests from the same actor and from different actors.
- Consider distributed deployments where local locks are insufficient.
- Background jobs and async workflows that can be triggered twice, reordered, or raced with a foreground request mutating the same entity.
- Verification uses a parallel-request driver (see `../workflow/verification_protocols.md`) — a concurrency driver is the default and required method, not an artificial harness.

### Sub-forms of BL-RACE-LOGIC

Two sub-forms are distinguished by chain shape and the invariant they violate — both verify with the concurrency protocol, but check for different evidence:

- **Concurrent idempotency bypass (single-use under concurrency, BLA1)**: a single-use artifact (coupon redemption, refund, vote, withdrawal, ticket) consumed by N parallel requests through a check-then-consume window. Chain shape: the canonical two chains sharing one `resource_ref`, each transfer(check) → guard(single-use, missing under concurrency) → sink(consume). Evidence target: duplicate consumption count > 1 for a resource with `uses = 1`.
- **Workflow order bypass under concurrency (BLA2)**: racing the **final** step of a multi-step workflow against its required prerequisite (confirm before pay, approval before execution, settlement before payout). Chain shape differs: **multiple entries (prerequisite step + final step), guard(workflow-order precondition, missing), no shared `resource_ref`** — the victim is the workflow state machine, not a single resource row. Evidence target: final step accepted while prerequisite never completed.

## Artifact lifetime and replay (BL-REPLAY)

- For each operation that consumes a resource (coupon, gift card, one-time token, vote, invite, transfer): atomic check-and-consume, or read-modify-write without a lock?
- One-time tokens, nonces, magic links, SMS/OTP codes, invitation codes: invalidated on use, on expiry, and on credential change? Replay of a stale artifact is a finding.
- Session/token invalidation on logout, password change, role change, account disable.
- API key rotation: a window where both old and new keys are valid beyond the documented grace period?

## Internal state disclosure (BL-INFO-DISCLOSURE)

The root cause is a **differential oracle**: valid vs invalid inputs produce distinguishable responses. Enumerate the five forms per endpoint that takes an identity, credential, or resource reference:

- **Distinct error messages**: "username not found" vs "wrong password" — pinpoints which validation failed, enabling enumeration.
- **Message detail level**: stack traces, validation notes, or internal identifiers returned to the client.
- **UI element presence**: optional fields or links appearing only for valid cases ("resend activation" shown for existing users).
- **Status indicators**: different icons/colors/HTTP codes for valid vs invalid resources.
- **Timing variations**: hashing or DB lookups for valid inputs vs immediate failure for invalid ones (~0.4s vs ~0.05s is a working oracle).

Probe pairs to construct: existing user + wrong password vs ghost user; existing resource id vs fabricated id; valid vs tampered token. Boundary vs BL-REPLAY: replay asks "is the artifact still accepted"; the oracle asks "does the response tell me whether it exists". Verification: response-differential protocol (see `../workflow/verification_protocols.md`).
