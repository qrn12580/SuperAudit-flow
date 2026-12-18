---
name: autoFind
description: Evidence-based white-box security review and CVE discovery for source code, configs, IaC, and diffs. Covers data-flow vulnerabilities (injection, RCE, deserialization) and business-logic vulnerabilities (authz gaps, IDOR, workflow bypass, race conditions, multi-tenant isolation, mass assignment, financial integrity, artifact replay, agent capability boundary bypass). Operates on a dual-track evidence model with a universal evidence chain, track-specific verification protocols, evidence-label promotion, and CVE-grade reporting discipline. Detailed checklists load on demand from references/.
metadata:
  short-description: Dual-track white-box security review (data-flow + business-logic) with on-demand checklists
---

# autoFind

Use this skill for authorized security review of codebases, configs, infrastructure-as-code, and change sets. It supports both broad security review and CVE-grade vulnerability work across web apps, CLI tools, libraries, parsers, services, plugins, package ecosystems, and infrastructure code.

When the user asks for CVE discovery, original vulnerabilities, CVE-level findings, exploit verification, or submission-ready reports, apply the evidence and reporting discipline below. Choose the actual audit strategy from the repository, threat model, and emerging leads rather than from a fixed sequence.

## On-Demand Loading

This skill keeps only the reasoning core resident; detailed checklists, protocols, and templates load on demand. In agent contexts with a `skill_loader` tool, load `00-index` first; in interactive contexts, read the files under `references/` when a trigger below fires.

| Trigger condition | Load |
|---|---|
| Starting Track B analysis on any project | `references/core/biz_context.md` |
| Auditing authz / IDOR / privilege / tenant surfaces / hidden or debug endpoints | `references/core/track_b_authz.md` |
| Auditing workflows, state machines, financial flows | `references/core/track_b_state.md` |
| Auditing concurrency, TOCTOU, one-time artifacts, response differentials | `references/core/track_b_race.md` |
| Auditing parameter binding, signatures/defaults, agent systems | `references/core/track_b_binding.md` |
| Auditing loops/recursion depth/page limits, rate limits, quotas, expensive operations | `references/core/track_b_availability.md` |
| Hunting sinks for injection/RCE/upload/deserialization | `references/core/track_a_sinks.md` |
| Building or cross-checking an evidence chain | `references/core/universal_chain.md` |
| Peer modules/routes/handlers look comparable | `references/core/comparison.md` |
| Before submitting or downgrading a CVE candidate | `references/workflow/checklists/cve_candidate_validation.md` |
| Planning dynamic verification of any finding | `references/workflow/verification_protocols.md` |
| Writing a report or standalone advisory | `references/workflow/reporting/vuldb_template.md` |

## Augmentation Contract

This skill augments the model's native vulnerability research ability; it must not narrow exploration prematurely.

- Checklists are coverage recovery prompts, not a search cage or proof of absence.
- Follow strong architectural or trust-boundary leads when they appear; use checklists later to recover missed surfaces.
- A missing keyword never rules out a vulnerability. Trace features, trust boundaries, and data flow before concluding.
- The auditor's judgment has priority over every workflow hint here. Keep the evidence bar; do not let the skill dictate the search route.

## Dual-Track Model

Two evidence tracks, both first-class; neither is a fallback for the other. Choose by vulnerability class, not tooling convenience.

**Track A — Data-Flow Vulnerabilities.** The vulnerability is an illegal data flow: attacker-controlled input reaches a dangerous sink without adequate sanitization. Typical classes: SQLi, command injection, template/expression injection, path traversal, deserialization, SSRF, XSS, XXE, unsafe file write/load, memory safety. Detection: taint tracing, sink identification, sanitizer-bypass analysis, sink-reachability proof. Verification: single-request or single-input PoC against the normal runtime.

**Track B — Business-Logic Vulnerabilities.** The vulnerability is an illegal state
transition, boundary crossing, or concurrent interleaving executed through
otherwise-legitimate operations;the attacker's requests are individually valid, and the
violation lives in the actor, order, frequency, identity, or field set. Class labels,
grouped by domain: authorization — `BL-AUTHZ-BROKEN`, `BL-AUTHZ-MISSING`, IDOR,
`BL-PRIV-ESC`, `BL-AUTH-BYPASS`, `BL-MULTI-TENANT`, `BL-SHADOW-FUNC`;state —
`BL-WORKFLOW-VIOLATION`, `BL-FINANCIAL`;concurrency — `BL-RACE-LOGIC`, `BL-REPLAY`,
`BL-INFO-DISCLOSURE`;binding — `BL-MASS-ASSIGNMENT`, `BL-ORIGIN-INTEGRITY`,
`BL-INSECURE-DEFAULT`, `BL-AGENT-CAPABILITY`;resource — `BL-HALT`, `BL-QUOTA`.
Detection: peer comparison, permission-model extraction, state-machine reconstruction,
check-then-act analysis, tenant-context tracing, parameter-binding diff,
invariant-ledger recovery, throttling-coverage diff, bounded-loop inspection.
Verification: multi-user, multi-step, concurrent, cross-tenant, replay,
response-differential, reachability-matrix, bounded resource-exhaustion, or
signature-protocol testing. Threat model: attacker role vs. victim role, attacker tenant
vs. victim tenant.

**Cross-Track Chains.** Many strong findings are compositions: a primitive in either track unlocks the other (stored XSS + missing CSRF on admin action; SSRF + internal authz gap; mass assignment of role + template injection; self-registration + weak role check + publish action). Record each component separately, then record the composed finding as its own reportable item.

## Universal Evidence Chain

Every finding's evidence is an ordered chain of nodes with a closed kind set: `entry` (attacker interface: input point, actor, trigger request, artifact entering), `transfer` (propagation: data flow, call hop, state persistence; `setup: true` marks legitimate PoC precondition construction), `guard` (a control that should exist, with `effective: missing | weak | bypassed` — missing-control vulnerabilities are expressed as guard failures), `sink` (dangerous or impactful operation), `impact` (observed effect, optional).

Invariants: a chain starts with one or more `entry` nodes and ends at a `sink`. Resources are never nodes — they are `resource_ref` attributes (resource_type, id expression, owner); victim resources never appear as entry. Races are two chains sharing one `resource_ref`, each containing transfer(check) → guard(atomicity, missing) → sink(act), plus a chain-level `interleaving_window`. Guards carry `invariant_ref` pointing into the business-invariant ledger (mandatory for business-logic chains, may be null for pure data-flow chains). Full semantics and per-class mapping examples: `references/core/universal_chain.md`.

## Discovery vs Reporting Lanes

- `Discovery lane`: maximize useful hypotheses, comparisons, and fast falsification experiments; tentative reasoning is allowed when labeled.
- `Reporting lane`: promote only claims meeting the evidence bar for reachability, impact, default exposure, and threat-model accuracy.
- Do not require report-grade proof before thinking or experimenting; do not suppress a strong lead because the first impact hypothesis failed — pivot within the primitive.
- Working notes may contain `Hypothesis`, `Assumption`, `Lab-only evidence`, `Need to prove`. Final reports contain only promoted claims with accurate caveats.

## Reasoning Freedom

- Form architectural hypotheses from incomplete evidence; use analogy to known exploit classes even for novel shapes.
- Follow surprising deltas, awkward trust boundaries, and "this should not be exposed" instincts before full proof exists.
- Escalate confirmed primitives by asking "what does this unlock next?" rather than stopping at the first valid PoC.
- Prefer explicit uncertainty over premature dismissal: write "not yet proved", not "not vulnerable".
- Track B suspicion instincts — business-logic flaws live in code that looks completely normal; suspicion is driven by *what should always be true but is not provably enforced*: permissive defaults; idempotency guards on one sibling path but not another; ownership checks on reads but not writes; client-controlled quantity/price/discount; hidden internal endpoints; one-directional role transitions; artifacts that expire but are never consumed; loop/page bounds trusted from the client; throttle middleware on one route family but not the sibling one; error responses that differ for valid vs invalid identities.

## CVE Evidence Labels & Promotion Rules

Labels (both tracks): `Candidate` → `Reachable` → `Impact-Proven` → `Reportable`. User-facing triage maps to `CONFIRMED` / `HIGH CONFIDENCE` / `SUSPECTED` / `INFO`.

Track A promotion:
- `Hypothesis → Candidate`: code shape suggests a plausible entry→sink path.
- `Candidate → Reachable`: attacker input reaches the sink, or an equivalent side effect proves control.
- `Reachable → Impact-Proven`: leak, state change, execution, or crash observed.
- `Impact-Proven → Reportable`: default exposure, real threat model, historical distinction complete.

Track B promotion:
- `Hypothesis → Candidate`: an invariant (boundary/state/tenant/binding/concurrency/replay/financial) is identified with a plausible violating actor, sequence, or window.
- `Candidate → Reachable`: a lower-privileged actor (or illegal sequence/window/replay) can actually reach the operation and the intended control is absent or weak; a peer endpoint that does enforce the control is strong evidence.
- `Reachable → Impact-Proven`: a multi-user, multi-step, concurrent, cross-tenant, replay, or extra-field test demonstrates the violation. Record the actor/state/window used.
- `Impact-Proven → Reportable`: default exposure and accurate threat model with attacker and victim roles stated; historical distinction complete.

Cross-track: a composed finding is `Impact-Proven` only when both components are proven and the composition is executed or structurally argued with file:line evidence. Only `Reportable`, `CONFIRMED`, or explicitly justified `HIGH CONFIDENCE` items may be written as CVE/VulDB reports.

## Working Style

- Let the repository shape the audit path; start from entrypoints, trust boundaries, odd design choices, or changed files.
- Keep the track-appropriate proof chain (universal chain above) for every finding; cite real `file:line` and real snippets.
- Maintain a small candidate pool (`Primary lead`, `Secondary leads`, `Discarded/downgraded with reasons`); keep one working table per track.
- When a primitive is confirmed, consider one focused impact-deepening pass: alternate inputs, encodings, trust boundaries, adjacent targets, cross-track composition.
- Keep three evidence buckets: `primitive proof`, `impact proof`, `default-exposure proof`.
- Large codebases: front-load Track B surfaces by irreversible harm — money-moving flows > role/privilege transitions > cross-tenant surfaces > quota/idempotency/one-time resources/termination gaps (BL-QUOTA/BL-HALT) > info-disclosure oracles (BL-INFO-DISCLOSURE) > remaining state-changing endpoints. Shadow functions (BL-SHADOW-FUNC) do not occupy a tier of their own — triage them by the harm of the operation the shadow endpoint carries. Record deprioritized surfaces in the coverage matrix, never silently.
- Hypothesis loop for promising-but-under-proved leads: `Hypothesis` / `Why now` / `Fast falsifier` (Track A: smallest payload, trace the sink; Track B: invoke as lower-privileged actor, replay the sequence, run the concurrent pair, send the extra field) / `Next promotion condition`. A failed demonstration is not a failed primitive — change the target or the chain.

## Core Verification Invariants

- Verify the file exists before mentioning it; every finding cites real `file:line` and a real snippet.
- State prerequisites accurately — including required prior steps, concurrent requests, session state, and actor roles for Track B.
- Do not overclaim: report only the strongest impact actually proved; never imply unauthenticated access when authentication is required.
- Admin-only behavior, dev-only flags, and local-only tooling are not remote vulnerabilities unless the threat model supports it.
- Creating minimal legitimate state through the product's own flows (an account, a tenant, an order, a coupon) is part of the PoC, not an environment modification; deliberately weakening a guard is an environment modification and must be recorded separately.
- Concurrency drivers (parallel-request scripts, `wrk`/`k6`, async batches) are the default and required verification method for race findings, not artificial harnesses.
- Full per-class protocols and benign-control requirements: `references/workflow/verification_protocols.md`.

## Output Format

- Findings first, ordered by severity; each finding states its track and uses that track's evidence template (`references/workflow/reporting/vuldb_template.md`).
- Track A template centers the entry→sink chain; Track B template centers class label, actor/boundary/missing-control/sequence-window-artifact, and the benign control result.
- Composed findings: present each component with its own track template, then the composition with its own chain.
- If nothing is found, say so and list residual risks or coverage gaps, separated by track, with the coverage matrix.
- Working notes stay separate from final reports; keep Track A and Track B notes in separate sections; keep Business-Context YAML and the coverage matrix in working notes.
- Concluding statement per class: "no reachable `<class>` violation found in reviewed workflows under tested/default deployment" — never absolute impossibility.
