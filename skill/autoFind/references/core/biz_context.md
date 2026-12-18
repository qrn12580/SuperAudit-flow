# Business-Context Extraction (mandatory before Track B analysis)

Extract and record the following before analyzing any Track B candidate. If extraction is impossible from the repository, state so explicitly and downgrade confidence accordingly. This is the analog of the Source/Sink inventory for Track A — without it, Track B analysis is guesswork.

1. **Actor model**: every role, group, tenant, and implicit identity (anonymous, service account, internal caller, plugin, background job, agent).
2. **Permission model**: for each actor, which operations on which resources are intended to be allowed. Sources: OpenAPI/Swagger, README, permission tables, DB schema (roles/permissions tables), frontend route guards, admin navigation, test fixtures, commit messages, issue trackers.
3. **Resource ownership model**: for each resource type, the intended owner and how ownership is represented (`owner_id`, `tenant_id`, `org_id`, `created_by`).
4. **State model**: for each stateful entity (order, ticket, account, deployment, job), states, allowed transitions, required preconditions, terminal states. Sources: state enums, status columns, transition methods, workflow definitions, BPMN/state-machine configs, frontend step wizards.
5. **Tenant model**: how tenant isolation is represented (row-level `tenant_id`, schema-per-tenant, DB-per-tenant, connection-level), where tenant context is set, how it propagates to data access layers.
6. **Parameter binding model**: for each entrypoint, which request fields are intended to be caller-settable, and how the framework binds them (strong parameters, DTO mapping, `@ModelAttribute`, `@RequestBody`, mass-assignment protection).
7. **Concurrency-sensitive operations**: check-then-act sequences (balance check → debit, coupon check → redeem, stock check → decrement, permission check → action, state check → transition) and the locking/atomicity mechanism in use.
8. **Business-invariant ledger**: recover claimed invariants from non-code artifacts, recording server-side enforcement status per entry:
   - `docs/`, README, product copy, marketing: each business claim implies an invariant ("ship only paid orders", "one coupon per user", "see only your own data");
   - DB schema: unique constraints, foreign keys, non-null constraints each imply an invariant the code should enforce before reaching the DB;
   - **migration history**: past integrity bug fixes are direct evidence of fragile invariants — re-check whether the fix is enforced on all paths;
   - **feature flags**: gated behaviors imply business rules that may be missing in the flag-off path;
   - admin console labels and UI copy: what the interface claims about roles, quotas, approvals vs. what the backend enforces;
   - test names and fixtures: what the test suite treats as an invariant.

**Output format**: record models 1–8 as structured YAML in working notes (actor → permission matrix; entity → state/transition table; entity → ownership field; entrypoint → bindable field whitelist; operation → atomicity mechanism; ledger entry → claimed invariant → enforcement status). The structured form is required so a second pass can cross-check the invariant derivation for convergence — if two passes derive different invariants, the divergence itself is an audit lead (prioritize chain-building over disputed ledger entries via `guard.invariant_ref`).
