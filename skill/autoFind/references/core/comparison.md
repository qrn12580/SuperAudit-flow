# Comparison As A Tool

Comparison is **the default method for Track B** and **one optional method for Track A**. When the codebase has meaningful peers, comparison often produces the strongest leads for authorization, ownership, workflow, and tenant-isolation issues.

## Peer-set definition

- Track A peers: routes with the same controller role, parser cases for the same format family, upload handlers, export/download endpoints, plugin hooks, CLI subcommands.
- Track B peers: admin vs. user variants of the same action; single vs. bulk endpoints; read vs. write operations on the same resource; endpoints in different tenants; endpoints across roles; endpoints that share a state machine; workflow steps within the same sequence.

## Procedure

1. Define a peer set with the same semantic role.
2. Identify the **gold standard**: the common authorization check, ownership check, tenant filter, state precondition, CSRF check, idempotency guard, rate/quantity limit, prior-step verification, or binding whitelist used by most peers.
3. Find the **outlier**: the target lacks the same control, performs it after the sink, uses a weaker variant, or trusts a field that peers treat as untrusted.
4. Trace the appropriate evidence chain for the outlier's track (universal chain). Comparison is a lead, not proof by itself.
5. For Track B, once an outlier is found, immediately run the corresponding verification protocol (`../workflow/verification_protocols.md`).
6. Merge all affected endpoints/files into one root-cause finding unless they are distinct vulnerabilities.
7. If comparison does not produce strong leads quickly, switch strategy: taint tracing for Track A; state-machine reconstruction, concurrency analysis, or invariant-ledger recovery for Track B.

## Anomaly sources beyond peers

Compare role names with enforcement, UI labels with backend checks, nullable DB fields with form defaults, admin navigation with route guards, documented defaults with actual config.
