# katia-plugin-runtime

Isolated runtime security primitives for the Katia plugin ecosystem.

## Mission 005: permission policy foundation

`src/permission-policy.js` evaluates an action using installation, plugin, approval, and action records. It fails closed unless installation is enabled, plugin and approval are approved, identity/version/hash values match, granted permissions are a subset of requested permissions, and the action's required permissions are granted. It is pure and assumes its input records were authenticated by the caller.

## Mission 006: isolated permission gate

`src/permission-gate.js` wraps the evaluator with injected repository methods: `getInstallation(pluginId)`, `getPlugin(pluginId)`, `getApproval(pluginId)`, and `getAction(pluginId, actionId)`. It checks exact plugin/action IDs and denies missing records, malformed requests, repository failures, and mismatches. The repository must authenticate records and serve actions from a trusted catalog.

## Mission 007: package integrity and signed manifests

- `src/package-integrity.js` checks package bytes against a canonical SHA-256 digest.
- `src/signed-manifest.js` verifies Ed25519 signatures over the exact manifest bytes.

The caller must verify the signature before parsing or acting on the same manifest bytes. A valid signature proves that the corresponding private key signed those bytes; it does not prove that the package is harmless or that manifest fields are acceptable.

## Mission 008: trusted keyring policy

`src/trusted-keyring.js` builds an immutable in-memory snapshot from key records supplied by the caller. It requires unique canonical key IDs, Ed25519 keys, the `manifest-signing` purpose, explicit active/revoked status, and a valid time window. Verification rejects unknown, revoked, not-yet-valid, expired, or malformed key references before delegating signature verification.

The clock is injectable for deterministic tests. If the clock is unavailable or invalid, verification fails closed. The registry snapshot cannot be mutated through the returned API.

**Critical trust boundary:** this module does not authenticate the registry or distribute keys securely. The records passed to `createTrustedKeyring` must already come from a trusted, authenticated source (for example, a pinned configuration or verified control-plane response). It also does not implement automated key rotation, revocation propagation, rollback protection, or emergency key compromise response. A locally constructed keyring is only as trustworthy as its input.

## Verification order

1. Load trusted key records from an authenticated source.
2. Construct the keyring and select a key by exact key ID.
3. Verify the signature over the exact manifest bytes.
4. Parse those same verified bytes and validate a strict manifest schema and policy.
5. Compare the package bytes against the manifest's trusted digest.
6. Only then may a separately designed installation flow consider the package.

These primitives are not yet connected to a package installation pipeline, Worker, D1 database, or plugin execution boundary. They do not execute or sandbox plugin code.

## Run checks

Requires Node.js 22 or newer.

```sh
npm run check
npm test
```

## Remaining work before production

- Define and validate a strict manifest schema.
- Authenticate and distribute the key registry; design rotation, revocation propagation, rollback protection, and emergency key replacement.
- Connect signature and digest verification to a controlled package acquisition/install pipeline.
- Implement an authenticated repository adapter.
- Validate action inputs and enforce resource/time limits at every execution boundary.
- Add integration tests against a disposable test database and staging service.
- Obtain independent security review before any production rollout.

No deployed Worker, D1 database, plugin store, or live Katia environment is modified by these missions.
