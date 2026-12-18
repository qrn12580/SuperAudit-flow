# Report Templates

## Finding block (in-review output)

Findings first, ordered by severity. Each finding states its track and uses that track's template. Do not stack buzzwords; one clear vulnerability type per finding, plain direct wording, only the impact proven by local verification.

**Track A — Data-Flow finding template**
- Issue (one clear vulnerability type)
- Evidence (real file:line + snippets)
- Exploit path: `entry → transfer* → [guard: weak/bypassed] → sink → impact` (universal chain; the data-flow shape)
- Impact (strongest proved effect)
- Remediation
- Confidence label (`CONFIRMED` / `HIGH CONFIDENCE` / `SUSPECTED` / `INFO`)
- CVE eligibility statement

**Track B — Business-Logic finding template**
- Issue + class label — one of the 18 aligned labels : `BL-AUTHZ-BROKEN`,
`BL-AUTHZ-MISSING`, IDOR, `BL-PRIV-ESC`, `BL-AUTH-BYPASS`, `BL-MULTI-TENANT`,
`BL-SHADOW-FUNC`, `BL-WORKFLOW-VIOLATION`, `BL-FINANCIAL`, `BL-RACE-LOGIC`, `BL-REPLAY`,
`BL-INFO-DISCLOSURE`, `BL-MASS-ASSIGNMENT`, `BL-ORIGIN-INTEGRITY`,
`BL-INSECURE-DEFAULT`, `BL-AGENT-CAPABILITY`, `BL-HALT`, `BL-QUOTA`
- Evidence (real file:line + snippets)
- Chain: `Actor / Boundary / Missing-or-Weak Control (effective: missing|weak|bypassed, invariant_ref) / Sequence-Window-Artifact / Impact`
- Benign control result (side by side with the malicious outcome)
- Impact; Remediation; Confidence label; CVE eligibility statement

**Composed findings**: present each component with its own track template, then the composition with its own chain.

## Standalone report (CVE/VulDB submission)

Fixed structure unless the target program mandates another:

1. Title: component + vulnerability type + one-line impact (no buzzword stacking).
2. Affected version/commit (and fixed version if known).
3. Vulnerable file/function with real code snippets.
4. Track-appropriate evidence chain (universal chain, per templates above).
5. Exploit prerequisites — for Track B include actor setup, resource setup, required prior steps, concurrent requests, session state; never imply unauthenticated remote access when authentication is required.
6. Full PoC: exact commands, requests, payloads, scripts; expected output; failure condition; benign control; concurrent driver invocation for race findings.
7. Step-by-step reproduction (maintainer-reviewable without reconstructing the path).
8. Observed output / evidence package (logs, default-build result, version info).
9. Proven impact (strongest actually demonstrated).
10. Historical difference (CVE/advisory/issue search scope and conclusion).
11. Suggested repair.

## Working notes (separate from final reports)

- Keep `exploration notes` and `final claims` separate so aggressive reasoning does not leak into report wording.
- Keep Track A and Track B notes in separate sections so reasoning in one track does not contaminate the other.
- Keep the Business-Context YAML (models 1–8) and the coverage matrix in working notes, not in the final report, unless requested.
- Working notes may include candidates, dead ends, commands, logs, evidence files, `Hypothesis`/`Assumption`/`Lab-only evidence`/`Need to prove` labels.

## Coverage matrix (concluding an audit)

- Rows: reviewed workflows, stateful entities, or surface groups (from Business-Context Extraction).
- Columns: invariant classes — authorization, ownership, tenant isolation, exposure governance (shadow functions), state integrity, concurrency/atomicity, parameter binding, origin/integrity, artifact lifetime, differential responses, financial integrity, agent capability, insecure defaults, termination/loop bounds, rate limits/quotas.
- Cells: `checked (<method used>)` or `not checked (<reason>)`.
- Deprioritized surfaces appear as `not checked`, never omitted silently; unextractable Business-Context models are recorded as coverage limitations (Track B confidence is bounded by extraction completeness).
- Closing statement per class: "no reachable `<class>` violation found in reviewed workflows under tested/default deployment" — never absolute impossibility.
