# Track B — Workflow / State Machine / Financial Integrity Prompts

## Workflow and state machine

- For each stateful entity, enumerate states and allowed transitions; verify each transition endpoint validates the current state.
- Transitions that can be skipped (pay → ship without payment).
- Transitions that can be reversed (refund after cancel).
- Transitions callable before prerequisites complete, across distributed commands or within unguarded internal sub-states.
- Intermediate state tokens: signed, session-bound, single-use, time-limited? Can step N+2 be reached directly with a fabricated state token, session, or request ID?
- Idempotency gaps (repeat a one-time operation).
- TOCTOU in state checks (check then act without locking) — for full race treatment see `track_b_race`.
- Workflow steps that trust a client-supplied state field.
- Admin overrides that bypass the state machine without audit.
- Approval steps that can be applied after the fact.

## State-driven analysis variant

Run the loop through a state lens before testing:

- `States`: distinguishable states in this workflow (unpaid/paid/shipped; pending/approved/rejected; guest/user/admin; draft/published).
- `Transitions`: which endpoints or operations move between states.
- `Guards`: the precondition that should hold at each transition (ownership, role, prior step, verified identity, sufficient balance, once-only usage).
- `Invariant`: the business property that must always hold (balance conservation, payment-before-shipping, tenant isolation, approval-before-execution, refund ≤ payment).
- `Attack`: can the attacker reach a transition without the guard, in the wrong order, at the wrong time, at the wrong frequency, under the wrong identity, or with a stale artifact?

## Financial integrity (BL-FINANCIAL)

- Negative/zero/extreme values in quantity, amount, price, discount, weight, count fields: does the server validate sign, range, type? Negative-quantity checkouts, negative-amount transfers, zero-cost upgrades.
- Currency and rounding: is the amount computed server-side from trusted data, or accepted from the client?
- Discounts: stacking beyond intended bounds; coupons applying to already-discounted prices.
- Refunds: refund exceeding payment; partially refunded orders refunded again; refunds after cancellation, dispute, or chargeback.
- Balance conservation: internal transfers preserve totals; fees/interest settable to negative.
