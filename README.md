# katia-plugin-runtime

Isolated runtime security primitives for the Katia plugin ecosystem.

## Mission 005: permission policy foundation

`src/permission-policy.js` evaluates a plugin action using installation, plugin, approval, and action records. It fails closed unless the installation is enabled, plugin and approval are approved, identity/version/hash values match, granted permissions are a subset of requested permissions, and the action's required permissions are granted.

The evaluator is pure. It performs no I/O and assumes records were authenticated by the calling service.

## Mission 006: isolated permission gate

`src/permission-gate.js` wraps the evaluator with an injected repository contract:

- `getInstallation(pluginId)`
- `getPlugin(pluginId)`
- `getApproval(pluginId)`
- `getAction(pluginId, actionId)`, returning an action with its canonical `id`

The gate verifies the returned plugin and action IDs match the exact request. Missing records, malformed requests, repository failures, and mismatched IDs are denied. Repository errors are not exposed.

The repository remains responsible for authenticating records and serving actions from a trusted catalog.

## Mission 007: package integrity primitive

`src/package-integrity.js` verifies package bytes against a canonical SHA-256 digest in the form `sha256:<64 lowercase hexadecimal characters>`. It rejects malformed inputs and uses a constant-time comparison for equal-length digest strings.

**Critical trust boundary:** the expected digest must come from an authenticated, trusted source, such as a verified signed release manifest. A digest supplied by the same untrusted source as the package proves nothing about authenticity. This primitive does not verify signatures or establish trust in the expected digest. It does not parse or execute packages and is not a sandbox.

The package integrity verifier is currently a standalone primitive; it is not yet wired into the permission gate or a package installation pipeline.

## Run checks

Requires Node.js 22 or newer.

```sh
npm run check
npm test
```

## Remaining work before production

- Define and verify an authenticated release-manifest/signature format.
- Connect package digest verification to a trusted package acquisition pipeline.
- Implement an authenticated repository adapter.
- Validate action inputs and enforce resource/time limits.
- Apply authorization and integrity checks at every relevant execution boundary.
- Add integration tests against a disposable test database and staging service.
- Perform independent security review before any production rollout.

No deployed Worker, D1 database, plugin store, or live Katia environment is modified by these missions. The code here does not execute plugin code.
