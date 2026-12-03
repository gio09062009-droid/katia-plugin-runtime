# katia-plugin-runtime

Isolated runtime policy primitives for the Katia plugin ecosystem.

## Mission 005: permission policy foundation

This repository contains a standalone permission evaluator in `src/permission-policy.js`. It uses a fail-closed policy and allows an action only when the installation is enabled, plugin and approval records are approved, identity/version/hash values match, granted permissions are a subset of requested permissions, and the action's required permissions are granted.

The evaluator is pure. It does not fetch records, verify signatures, execute plugin code, or establish that supplied records are trustworthy.

## Mission 006: isolated permission gate

`src/permission-gate.js` adds a small integration boundary around the evaluator. It receives an explicitly injected repository with four methods:

- `getInstallation(pluginId)`
- `getPlugin(pluginId)`
- `getApproval(pluginId)`
- `getAction(pluginId, actionId)`, which must return an action containing its canonical `id`

The gate loads those records, checks that the returned plugin and action IDs exactly match the request, denies missing or unavailable records, and passes the loaded values to the policy evaluator. Repository errors are converted to a generic denial so internal storage details are not returned.

**Trust boundary:** the injected repository is responsible for authenticating records and ensuring that action definitions come from a trusted catalog. The gate is not a database adapter, signature verifier, sandbox, or plugin executor. It never runs plugin code and must not be treated as production-ready.

## Run checks

Requires Node.js 22 or newer.

```sh
npm run check
npm test
```

## Remaining work before production

- Implement and review an authenticated repository adapter.
- Verify package integrity against a trusted digest/signature.
- Validate action inputs and enforce resource limits.
- Apply authorization at every action execution boundary.
- Add integration tests against a disposable test database and staging service.
- Perform independent security review before any production rollout.

No deployed Worker, D1 database, plugin store, or live Katia environment is modified by this mission.
