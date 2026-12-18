# Universal Evidence Chain — Full Semantics

Every vulnerability class — data-flow, business-logic, configuration, memory-safety, sandbox-escape, composition — is expressed as ONE chain model. Never invent new node kinds.

## Node kinds (closed set)

- `entry` — the attacker's interface with the system: an input point (request, CLI arg, uploaded file, protocol message, package metadata), an actor (role, tenant, session), a trigger request, or an artifact entering the system. The data-flow `source` is an entry. A workflow trigger is an entry. A lower-privileged actor is an entry.
- `transfer` — propagation: data passing between functions/layers, call hops, state persisted to storage, privilege assumptions inherited across layers. `setup: true` marks a legitimate PoC precondition step (creating an account, an order, a coupon through the product's own flows) — distinct from attacker-controlled propagation.
- `guard` — a control that should exist on this path. `effective` is a tri-state: `missing` (no check at all), `weak` (check exists but is insufficient: too narrow, wrong order, wrong strength), `bypassed` (check exists and is circumventable — encoding, case, race, type confusion). Missing-control vulnerabilities (authz gap, missing state validation, non-atomic check-then-act, absent binding whitelist, missing default hardening) are all expressed as guard failures, not as absent nodes.
- `sink` — the dangerous or impactful operation: command execution, file write, query execution, state transition, boundary crossing, disclosure, signing, payment.
- `impact` — the observed effect (optional but recommended for Impact-Proven labels).

## Structural invariants

1. A chain starts with **one or more** `entry` nodes and ends at a `sink` (optionally followed by `impact`). Multi-step workflows legitimately have several entries (e.g., apply coupon A, apply coupon B, checkout).
2. Every node carries `file`, `line`, `evidence` (real code), and `reachable` (default-config reachability).
3. Resources are never nodes. A resource (balance row, inventory item, coupon, file, tenant record) is a `resource_ref` attribute on the nodes that touch it: `{resource_type, id_expr, owner}`. The victim's resource never appears as an entry — ownership is expressed only through `resource_ref.owner`.
4. Races: two chains sharing the same `resource_ref`, each containing transfer(check) → guard(atomicity, missing) → sink(act), plus a chain-level `interleaving_window` recording the scheduling window evidence.
5. `guard.invariant_ref` points into the business-invariant ledger (see `biz_context`). Mandatory for business-logic chains; may be null for pure data-flow chains.

## Per-class mapping examples

- SQL injection: entry(user input) → transfer*(validation/format) → guard(sanitization, weak) → sink(query exec) → impact.
- IDOR: entry(actor B request with A's resource id) → guard(ownership check, missing) → sink(load/update A's resource) → impact.
- Workflow violation: entry(pay) → entry(ship-direct) → guard(state precondition, missing) → sink(transition) → impact.
- Race on coupon redeem: two chains, each entry(redeem) → transfer(check remaining) → guard(atomicity, missing) → sink(decrement); shared resource_ref(coupon); interleaving_window(t between check and decrement).
- Mass assignment: entry(extra field `role`) → transfer(binding) → guard(writable-field whitelist, missing) → sink(persist) → impact.
- Insecure default: entry(default config activation) → guard(default hardening, missing) → sink(exposed behavior) → impact.
- Sandbox/expression escape: entry(user code/expression) → transfer(engine parse) → guard(escape prevention allowlist, bypassed) → sink(host operation) → impact.
- Cross-track composition: prove each component chain independently, then a composed chain whose nodes reference the components.

## Anti-patterns

- Enumerating a different chain shape per vulnerability class (kind set stays closed; new classes map onto it).
- Free-text node roles (defeats hallucination checks — every node must cite real file:line).
- Victim resources as entry nodes (mixes attacker/victim identity semantics).
- "Resource nodes" for races (resources are refs, not kinds).
- Dropping `invariant_ref` on business-logic guards — the ledger linkage is what makes Business-Context extraction → chain → verification one pipeline; a guard without its invariant is a syntax node without semantics. Divergent invariant derivations between two passes are themselves audit leads: prioritize chain-building over ledger entries whose enforcement status is disputed.
