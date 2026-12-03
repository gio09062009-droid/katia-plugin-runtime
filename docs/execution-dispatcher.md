# Isolated execution dispatch boundary

`createIsolatedExecutionDispatcher` is an orchestration boundary, not a sandbox.

## Dispatch sequence

1. Validate the authenticated principal and request identifiers.
2. Copy and bound the JSON action input (depth, nodes, keys, strings, and total bytes).
3. Ask the permission gate to authorize the exact action.
4. Require the exact approved plugin version and SHA-256 returned by the trusted gate.
5. Send only the pinned identity, action input, principal, and request ID to an injected executor adapter.
6. Validate and bound the JSON result before returning it.

If authorization fails or does not contain the exact package identity, the executor is never called.

## Non-negotiable isolation requirement

The injected `sandboxExecutor` must be a separately reviewed isolation service. It must independently:
- Fetch only the exact approved package version and digest.
- Verify package integrity before loading.
- Execute in a separate sandbox/worker boundary, never in the API Worker or main runtime context.
- Enforce CPU, memory, wall-clock, network, filesystem, and output limits.
- Deny access to secrets, D1/R2 bindings, environment variables, and other users' data by default.
- Terminate and discard the execution context after the action where feasible.

This repository does not implement those controls, does not load or evaluate plugin code, and cannot prove that an injected executor is isolated. Do not connect an in-process function or `eval`/dynamic-import based executor and call it a sandbox.

## Status

The permission gate now returns the exact authorized version and package digest. The dispatcher is covered by unit tests, but no sandbox provider is selected or connected, and no plugin action is executable yet.
