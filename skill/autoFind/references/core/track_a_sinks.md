# Track A — Data-Flow Sink & Entry Prompts

Coverage prompts for sink hunting. They recover missed surfaces; they are not a proof of absence.

## RCE and server-side code execution

- Command execution sinks: `system`, `exec`, `shell_exec`, `passthru`, `proc_open`, `popen`, task runners, hooks.
- Dynamic code loading: `eval`, `assert`, dynamic `include`/`require`, template compilation, plugin loading.
- Write-to-execute paths: upload to executable webroot, theme/template editors, backup restore, importers, archive extraction, config writes that alter executable paths.
- Unsafe deserialization or parser gadget paths: `unserialize`, PHAR, YAML/XML object loading, expression engines.
- Scheduled/background execution: cron/task definitions, queue workers, install/update scripts, package lifecycle hooks.

## Web application chains

- Stored XSS + admin browsing + CSRF-less state-changing endpoints.
- Path or URL control + file/network I/O.
- Weak default credentials, debug routes, exposed installers, partial admin modules.

## Primitive deepening

- SSRF: same-host different-port, localhost aliases, numeric/hex/IP literal variants, redirects, response laundering via content-type or extension trust, internal GET/POST state-changing targets, metadata/config services, debug endpoints, proxy side effects.
- File upload/write: extension rewrite, MIME/magic mismatch, public webroot exposure, post-processing parsers, later retrieval contexts, write-then-execute chains.
- XSS/HTML injection: admin review paths, file manager/preview paths, CSP gaps, CSRF-less actions reachable from the XSS context, multi-step persistence.

## Memory / parser surfaces (parsers, media, document tools)

- Length fields, counters, array bounds, integer overflow, recursion depth, compression ratios, malformed structure handling, workflow state, resource ownership.

## Project-specific entry surfaces

- CLI tools: file parsing, path handling, archive extraction, command invocation, config loading, environment variables, output file creation, state files.
- Libraries: public APIs, unsafe defaults, caller-controlled buffers/paths/URLs, deserialization, parser state, resource limits.
- Services/daemons: protocol parsing, authentication gates, request lifecycle, privilege boundaries, rate limits, shared state.
- Package/plugin ecosystems: install scripts, plugin loading, sandbox boundaries, manifest parsing, permission models, publisher isolation.
- Infrastructure/config: exposed services, weak defaults, hardcoded secrets, IAM policies, container privileges, CI/CD tokens.

## Crypto and secrets

- Hardcoded keys, weak algorithms, token generation, cert validation.
