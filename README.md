# katia-plugin-runtime

Isolated runtime policy primitives for the Katia plugin ecosystem.

## Mission 005: permission policy foundation

This repository contains a standalone permission evaluator in `src/permission-policy.js`. It uses a fail-closed policy and allows an action only when the installation is enabled, plugin and approval records are approved, identity/version/hash values match, granted permissions are a subset of requested permissions, and the action's required permissions are granted.

The evaluator is pure. It does not fetch records, verify signatures, execute plugin code, or establish that supplied records are trustworthy.

## Mission 006 and 014: isolated permission gate

`src/permission-gate.js` adds a small integration boundary around the evaluator. Its request must contain:

- `principal.issuer` and `principal.subject`, created by trusted server-side authentication middleware after successful credential verification.
- `pluginId` and `actionId`.

The repository contract is:

- `getInstallation({ issuer, subject, pluginId })`
- `getPlugin(pluginId)`
- `getApproval(pluginId)`
- `getAction(pluginId, actionId)`, returning an action containing its canonical `id`

The installation record must include `ownerIssuer` and `ownerSubject`. The gate scopes the lookup and verifies that the returned installation belongs to the authenticated principal and requested plugin. It also checks the returned plugin/action IDs, denies missing or unavailable records, and passes the loaded values to the policy evaluator.

**Critical trust boundary:** never construct `principal` from request JSON, query parameters, or client-controlled headers. Only trusted authentication middleware may create it after validating a credential. The repository must enforce owner-scoped lookup in its data query and authenticate its records. The gate is not a database adapter, identity verifier, signature verifier, sandbox, or plugin executor. It never runs plugin code and is not production-ready.

## Run checks

Requires Node.js 22 or newer.

```sh
npm run check
npm test
```

## Remaining work before production

- Implement and review the authenticated repository adapter.
- Verify package integrity against a trusted digest/signature.
- Validate action inputs and enforce resource limits.
- Apply authorization at every action execution boundary.
- Add integration tests against a disposable test database and staging service.
- Perform independent security review before any production rollout.

No deployed Worker, D1 database, plugin store, or live Katia environment is modified by this mission.
