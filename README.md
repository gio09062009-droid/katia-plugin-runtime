# katia-plugin-runtime

Isolated runtime security primitives for the Katia plugin ecosystem.

## Mission 005: permission policy foundation

`src/permission-policy.js` evaluates a plugin action using installation, plugin, approval, and action records. It fails closed unless the installation is enabled, plugin and approval are approved, identity/version/hash values match, granted permissions are a subset of requested permissions, and the action's required permissions are granted.

The evaluator is pure. It performs no I/O and assumes its records were authenticated by the calling service.

## Mission 006: isolated permission gate

`src/permission-gate.js` wraps the evaluator with an injected repository contract:

- `getInstallation(pluginId)`
- `getPlugin(pluginId)`
- `getApproval(pluginId)`
- `getAction(pluginId, actionId)`, returning an action with its canonical `id`

The gate verifies the returned plugin and action IDs match the exact request. Missing records, malformed requests, repository failures, and mismatched IDs are denied. Repository errors are not exposed.

The repository remains responsible for authenticating records and serving actions from a trusted catalog.

## Mission 007: package integrity and signed manifests

`src/package-integrity.js` verifies package bytes against a canonical SHA-256 digest in the form `sha256:<64 lowercase hexadecimal characters>`. It rejects malformed inputs and uses a constant-time comparison.

`src/signed-manifest.js` verifies an Ed25519 signature over the exact manifest bytes. The intended order is: obtain the manifest bytes and signature, select a public key from a trusted/pinned key source, verify the signature, then parse those exact verified bytes, validate the manifest schema and policy, and compare the package digest against the manifest.

**Critical trust boundaries:**
- A public key passed into the verifier is not automatically trusted. The caller must select it from an authenticated/pinned key registry and manage key rotation and revocation safely.
- The signature is over the exact bytes. Do not parse and reserialize the manifest before verification; after successful verification, parse the same byte sequence that was verified.
- A valid signature proves that the holder of the corresponding private key signed those bytes. It does not prove the package is harmless or that every manifest field is acceptable.
- The digest verifier and signature verifier are separate primitives and are not yet wired into a package installation pipeline.

Neither primitive parses or executes package contents, provides a sandbox, or connects to production services.

## Run checks

Requires Node.js 22 or newer.

```sh
npm run check
npm test
```

## Remaining work before production

- Define a strict manifest schema, including plugin ID, version, package digest, and permitted metadata.
- Implement a trusted key registry with rotation, revocation, and key-purpose separation.
- Connect signature and digest verification to a controlled package acquisition/install pipeline.
- Implement an authenticated repository adapter.
- Validate action inputs and enforce resource/time limits.
- Apply authorization and integrity checks at every relevant execution boundary.
- Add integration tests against a disposable test database and staging service.
- Perform independent security review before any production rollout.

No deployed Worker, D1 database, plugin store, or live Katia environment is modified by these missions. The code here does not execute plugin code.
