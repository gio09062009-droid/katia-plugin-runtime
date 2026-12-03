# katia-plugin-runtime

Isolated runtime policy primitives for the Katia plugin ecosystem.

## Mission 005: permission policy foundation

This repository contains a standalone permission evaluator in `src/permission-policy.js`. It uses a fail-closed policy and allows an action only when the installation is enabled, plugin and approval records are approved, identity/version/hash values match, granted permissions are a subset of requested permissions, and the action's required permissions are granted.

The evaluator is pure. It does not fetch records, verify signatures, execute plugin code, or establish that supplied records are trustworthy.

## Mission 006, 014 and 018: isolated permission gate

`src/permission-gate.js` requires:

- `principal.issuer` and `principal.subject`, created by trusted server-side authentication middleware after successful credential verification.
- `pluginId` and `actionId`.

The repository contract is:

- `getInstallation({ issuer, subject, pluginId })`
- `getPlugin({ pluginId, version })`
- `getApproval({ pluginId, version, packageSha256 })`
- `getAction({ pluginId, version, actionId })`

The gate loads the user-scoped installation first. The exact installed version and digest then scope plugin, approval, and action lookups. The installation must include `ownerIssuer`, `ownerSubject`, `version`, and `hash`; these values are checked before authorization.

**Critical trust boundary:** never construct `principal` from request JSON, query parameters, or client-controlled headers. Only trusted authentication middleware may create it after validating a credential. The repository must enforce owner-scoped and version-scoped lookups in its data queries and authenticate its records. The gate is not a database adapter, identity verifier, signature verifier, sandbox, or plugin executor.\n\nThe execution dispatcher now accepts only permission-gate authorization and forwards a version/hash-pinned action to an injected isolated executor adapter. It bounds JSON input/output and fails closed. **It is not itself a sandbox**: no sandbox provider is implemented or connected, and plugin code is never loaded or evaluated in this repository.

## Execution boundary\n\nSee [docs/execution-dispatcher.md](docs/execution-dispatcher.md) for the required isolation contract and remaining sandbox work.\n\n## Run checks

Requires Node.js 22 or newer.

```sh
npm run check
npm test
```

## Remaining work before production

- Implement and review the authenticated D1 repository adapter.
- Verify package integrity against a trusted digest/signature.
- Validate action inputs and enforce resource limits.
- Apply authorization at every action execution boundary.
- Add integration tests against a disposable D1 database and staging service.
- Perform independent security review before any production rollout.

No deployed Worker, D1 database, plugin store, or live Katia environment is modified by this mission.
