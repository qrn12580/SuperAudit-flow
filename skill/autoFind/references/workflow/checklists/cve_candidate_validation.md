# CVE Candidate Validation Checklist

Apply before promoting any finding to `Reportable`/`CONFIRMED` or before downgrading/dropping it. Rules apply to both tracks unless marked.

## CVE-grade validation rules

- **Affected surface**: identify the affected component, endpoint, parser, command, API, file format, package, plugin, service, deployment option, workflow, state transition, or business rule.
- **Reachability (Track A)**: prove the vulnerable code is reachable from realistic attacker-controlled input (HTTP request, CLI argument, uploaded/imported file, package metadata, network packet, authenticated user action).
- **Boundary reachability (Track B)**: prove a lower-privileged actor (or illegal sequence/window/replay) can actually invoke the operation and the intended control is absent or weak. State the actor used, the intended actor, and the exact boundary crossed.
- **Default exposure**: is the feature enabled in the documented/default build? If not default, document the exact required configuration and limit the claim. **For Track B, "default exposure" means the workflow exists and is enabled in the default product, even if the attacker needs a legitimate low-privilege account.**
- **Dynamic verification**: verify locally whenever feasible using the normal runtime/test server/CLI/library harness/container/default build; for Track B, the applicable protocol from `verification_protocols.md`. Default build requirement: sanitizer/debug/assertion failures are auxiliary evidence only. If default verification is infeasible, state why explicitly.
- **Benign control**: same entrypoint and shape, changing only the suspected trigger (the actor, the state, the tenant, the field, the ordering, the concurrency level, the artifact lifetime). Report benign and malicious results side by side.
- **Real impact**: an observable security effect — unauthorized data access, auth bypass, privilege escalation, arbitrary file read/write, command execution, SSRF to a sensitive target, persistent script execution, crash, resource exhaustion — **and, for Track B: unauthorized state transition, cross-tenant data access, unauthorized attribute modification, financial loss, business-state corruption, workflow integrity violation, inventory/pricing manipulation, double-spend/double-refund/double-redeem**.
- **CVE eligibility**: reject or downgrade issues limited to best-practice hardening, self-XSS, spam/rate-limit abuse without boundary impact, purely virtual game-economy effects with no real-asset value, social-only abuse, or behavior requiring administrator control of trusted configuration. **Do not classify as best-practice hardening**: missing authorization on a state-changing operation; IDOR on a resource with a clear owner; privilege escalation through a user-reachable endpoint; workflow bypass producing a security-relevant state; multi-tenant isolation failure; mass assignment of a security-relevant field; race condition with security-relevant outcome; integrity-check bypass on a security-relevant flow; financial-integrity violation affecting real money or inventory; artifact replay enabling unauthorized access or one-time-resource reuse.
- **Threat model**: classify the vector accurately. Track A: unauthenticated remote, authenticated remote, local file processing, user-assisted, upload-triggered server-side, supply-chain/package-consumer, admin-only misconfiguration. Track B: attacker role and victim role, attacker tenant and victim tenant, attacker state and required state, attacker-controlled field and target field; for composed/agent findings, the agent-mediated path and the originating principal.
- **Historical difference**: check public CVEs, advisories, issues, release notes, and patches; compare root cause, affected function, input vector, exploit path, impact. Reject duplicates unless variant analysis is requested. **For Track B, also search for past fixes to the same workflow — "previously fixed" ordering/state/race bugs are a strong signal the invariant is fragile and may be incompletely enforced on other paths.** State the scope of the search instead of implying exhaustive global proof.
- **Minimal reproduction**: smallest reliable PoC with exact commands, requests, payloads, files, or scripts, plus expected output and failure condition. For Track B: actor setup, resource setup, exact sequence, and the concurrent driver invocation for race findings.
- **Evidence package**: PoC, command, logs, default-build result, benign-control result, version/commit, key file:line evidence, historical-search conclusion.
- Crashes and 500 errors are `BUG`/`INFO` unless default-reachable, repeatable, attacker-controlled, and causing meaningful service-wide DoS, data corruption, memory-safety impact, or another boundary effect.

## False-positive guardrail (final checks)

**Track B calibration (meta-rule, applies before the checks below)**: business-logic findings naturally have lower code-reading confidence than classic findings, because "correct behavior" depends on business intent rather than language semantics. **Do not discard a BL candidate solely because code reading is inconclusive about intent** — resolve the ambiguity with a dynamic experiment (drive the workflow, replay the artifact, race the endpoint, compare two accounts). Discard only when dynamic evidence contradicts the hypothesis. The checks below are reasons to *test harder*, not reasons to *drop silently*.

Track A checks:
- Affected code present in the tested version?
- Feature enabled by default or clearly documented as optional?
- Attacker-controlled input required and realistic?
- Vulnerable path reachable without developer-only flags?
- PoC triggers the intended code path? Reproducible?
- Impact observable and security-relevant? Prerequisites accurate? Threat model accurate?
- Root cause distinct from known CVEs and issues?
- All file and line references real?
- Did comparison identify a real missing guard, or only a stylistic difference?
- One root cause with multiple instances rather than many duplicated reports?

Track B additional checks:
- Is the intended control actually present elsewhere on the path (global middleware, repository base class, ORM scope, DB constraint) making the "missing" check redundant?
- Is the PoC actor actually lower-privileged than the intended actor, or is the "boundary" only nominal?
- Is the victim resource actually owned by a different actor, or shared by design?
- Is the illegal state transition security-relevant, or only a business inconsistency?
- Is the race window reachable in the default deployment (single instance, locking config, DB isolation level), or only in the lab?
- Is the cross-tenant access prevented by another layer (DB-per-tenant, network isolation), or is the row-level filter the only control?
- Is the mass-assigned field security-relevant, or benign metadata?
- Is the integrity check bypassable in default configuration, or only with a non-default algorithm?
- Is the replayed artifact actually invalid at replay time (consumed, expired, credential-rotated), or reuse within its intended lifetime?
- Is the financial anomaly exploitable for real value, or blocked by downstream settlement?
- Is the agent capability violation reachable through a content path the agent ingests, or only via system-prompt access the attacker lacks?
- Is the finding distinct from a known by-design authorization model?
- For composed findings: both components independently proven, and the composition executed or structurally argued?
- One root cause with multiple instances rather than many duplicated reports?
