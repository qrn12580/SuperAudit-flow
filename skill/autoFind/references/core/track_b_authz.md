# Track B — Authorization / IDOR / Privilege / Tenant Prompts

Comparison is the default method for this domain (see `comparison`); these prompts enumerate what to compare and what to check per endpoint.

## Authorization and IDOR

- For each write endpoint (`POST`/`PUT`/`PATCH`/`DELETE`), verify an ownership or role check exists and runs **before** the mutation.
- Compare read and write paths on the same resource: does the read enforce ownership while the write does not, or vice versa?
- Compare single-item and bulk endpoints: does bulk enforce per-element authorization?
- Compare admin and user variants of the same action: does the user variant check role?
- Enumerate object identifiers passed in path/query/body: `id`, `uid`, `user_id`, `owner_id`, `account_id`, `org_id`, `tenant_id`, `resource_id` — check each against the authenticated principal.
- Look for `findById`/`getOne`/`load`/`select` calls without an accompanying ownership predicate.
- Look for `@PreAuthorize`/`@Secured`/middleware checks on read endpoints but not on sibling write endpoints.
- Look for ownership checks that run **after** the mutation (write-then-check).

## Privilege escalation

- Trace every setter of `role`, `is_admin`, `is_staff`, `permissions`, `scope`, `group`, `team`, `org`, `tenant` — confirm they are not reachable from user-controllable input without an admin check.
- Role-change endpoints that check "is authenticated" but not "is admin".
- "Self-service" endpoints that allow updating more fields than intended.
- JWT/session claims trusted without server-side revalidation.
- "Invite" or "share" flows that grant more than intended.
- Graph/relationship operations (add member, add role, change parent) that bypass role hierarchy.

## Multi-tenant and isolation

- For each data access path, verify `tenant_id` (or equivalent) is enforced in the query, not only in the session.
- Tenant filters applied in the controller but not the repository, or vice versa.
- Raw queries, ORMs with tenant bypass, admin endpoints, and background jobs that omit tenant filtering.
- Cross-tenant object references in URLs and request bodies.
- Shared caches, queues, and file storage that use non-tenant-scoped keys.
- Super-admin or support roles whose tenant scope is not restricted.

## Shadow and internal functions (BL-SHADOW-FUNC)

Root causes in three flavors: **shadow functionality** (built outside governance, unknown to security), **deprecated functionality** (should have been removed, still routable), **obscured capabilities** (not in standard interfaces, discoverable by code inspection). The finding is not "missing authz" but "this should not be reachable at all" — the endpoint can pass all four access-control dimensions and still be a vulnerability:

- Unprotected internal/debug/test/mock/diagnostic endpoints reachable in production builds; check feature flags and build gates, not just route registration.
- Undocumented alternate paths: a second websocket/CLI/RPC channel bypassing the token checks protecting the documented one; hidden admin parameters (`?adminstep=`, `?debug=`).
- Admin helpers without role checks; hidden REST endpoints referenced only by mobile clients or internal scripts.
- Legacy routes not covered by newer middleware; routes registered conditionally by dev/test profiles but compiled into the production artifact.
- Discovery heuristics: grep route registrations for debug/internal/test/mock/diag/dev tokens; compare the route table against OpenAPI/README-declared surfaces; check `@Profile`/`NODE_ENV`/feature-flag guards around privileged handlers.
- Boundary vs BL-INSECURE-DEFAULT: code exists and should be unreachable (BL-SHADOW-FUNC) vs shipped configuration with unsafe values (BL-INSECURE-DEFAULT).
- Verification: reachability-matrix protocol (see `../workflow/verification_protocols.md`) — route table × auth requirement × feature flag × build config, request the shadow endpoint directly in the production-shaped build.
