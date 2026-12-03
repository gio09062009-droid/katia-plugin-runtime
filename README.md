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

The caller must authenticate and securely distribute the key records. This module does not implement key rotation, revocation propagation, rollback protection, or emergency key replacement.

## Mission 009: proposed manifest contract (schema 1)

`src/manifest-validator.js` validates the structure of a proposed plugin manifest. Required fields:

- `schema`: integer `1`
- `pluginId`: lowercase reverse-domain identifier, for example `com.katia.example`
- `version`: semantic version
- `packageDigest`: lowercase `sha256:<64 hex characters>`
- `permissions`: 1–32 unique permission identifiers

Optional display metadata: `name` (1–80 characters) and `description` (up to 500 characters). Unknown top-level fields are rejected.

This is a **proposed v1 contract**, not a claim about the current Store, SDK, Worker, or D1 schema. Those repositories do not yet publish a manifest specification. The contract must be reconciled with their real data model before integration. Permission identifiers are syntactically validated only; this module does not grant permissions or define what they do.

The validator accepts an already parsed JavaScript object. The caller must first verify the signature over the exact original bytes, then parse those same bytes, then validate the resulting object. This validator does not verify signatures, compute package digests, fetch files, install packages, or execute plugin code.

## Verification order

1. Load key records from an authenticated source.
2. Select the exact key ID and verify the signature over the original manifest bytes.
3. Parse those same verified bytes.
4. Validate the parsed object against schema 1.
5. Compare the package bytes against the manifest's digest.
6. Pass only verified metadata to a separately designed install flow.

These primitives are not connected to a package installation pipeline, Worker, D1 database, or plugin execution boundary. They do not execute or sandbox plugin code.

## Run checks

Requires Node.js 22 or newer.

```sh
npm run check
npm test
```

## Remaining work before production

- Publish and reconcile a canonical manifest contract across Store, SDK, API, and Runtime.
- Authenticate and distribute the key registry; design rotation, revocation propagation, rollback protection, and emergency key replacement.
- Connect signature, manifest, and digest verification to a controlled package acquisition/install pipeline.
- Implement an authenticated repository adapter.
- Validate action inputs and enforce resource/time limits at every execution boundary.
- Add integration tests against a disposable test database and staging service.
- Obtain independent security review before any production rollout.

No deployed Worker, D1 database, plugin store, or live Katia environment is modified by these missions.
