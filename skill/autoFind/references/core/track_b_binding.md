# Track B — Binding / Origin-Integrity / Defaults / Agent Capability Prompts

## Mass assignment and parameter binding

- For each entrypoint that binds request data to a domain object, verify the writable field set is explicitly whitelisted.
- Look for `@ModelAttribute`, `ModelDriven`, `bind(request, obj)`, `fromRequest`, auto-mapping, and generic `update(obj)` methods that copy all fields.
- Compare the request schema with the domain object schema; flag fields present in the domain object but absent from the request schema.
- Flag sensitive fields: `role`, `is_admin`, `balance`, `price`, `discount`, `status`, `owner_id`, `tenant_id`, `verified`, `approved`.
- Check nested objects and collections for recursive mass assignment.
- Check JS binding paths for prototype pollution as a subcase.
- Type-confusion variant (OWASP BLA3): the same field accepted under a different type to slip past validation — `"role": ["admin"]` or `{"role": 1}` where the string form is blocklisted, `__class__`/`__proto__` keys in Python/JS binders, or a struct tag reinterpreted by a lenient deserializer. Validation that checks values but not types is a weak guard, not a missing one.

## Insecure defaults and origin/integrity (BL-INSECURE-DEFAULT / BL-ORIGIN-INTEGRITY)

- Enumerate default configuration: debug flags, CORS `*`, permissive headers, default credentials, default JWT secrets, default encryption keys, verbose errors, enabled sample endpoints.
- Webhook/callback/import flows: signature or origin verification exists, is mandatory, and fails closed. Cover: missing signature check entirely, empty-signature acceptance, algorithm confusion (`none`/HS/RS mixups), key confusion, timestamp/replay windows.
- Message queues and inter-service calls: message integrity MACs and source identity, not just transport encryption.
- Update/install/plugin flows: signature verification not bypassable by empty/missing signatures.

## Agent/LLM systems (BL-AGENT-CAPABILITY)

- Enumerate the tool set exposed to the agent, the declared capabilities of each tool, and the actual permissions enforced at execution time.
- Look for divergence between declared tool scope and runtime enforcement.
- Context/memory injection paths that can alter agent behavior; prompt-injection surfaces in retrieved content, tool outputs, user-uploaded documents.
- Agent actions triggerable without the human-in-the-loop step the design requires.
- Whether tool arguments are validated against the **caller's** permissions or only against schema; whether the agent runs with a service-level identity that outranks the user; whether tool results are sanitized before re-entering model context; whether cross-session/cross-user memory isolation holds.
