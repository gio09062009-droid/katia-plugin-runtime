# katia-plugin-runtime

Isolated runtime security primitives for the Katia plugin ecosystem.

## Mission 005: permission policy foundation

`src/permission-policy.js` evaluates an action using installation, plugin, approval, and action records. It fails closed unless installation is enabled, plugin and approval are approved, identity/version/hash values match, granted permissions are a subset of requested permissions, and the action's required permissions are granted. It is pure and assumes its input records were authenticated by the caller.

## Mission 006: isolated permission gate

`src/permission-gate.js` wraps the evaluator with injected repository methods: `getInstallation(pluginId)`, `getPlugin(pluginId)`, `getApproval(pluginId)`, and `getAction(pluginId, actionId)`. It checks exact plugin/action IDs, binds each action record to the requesting plugin ID, and requires its permission list to match the action declaration in the signed manifest catalog stored with the trusted plugin record. It denies missing records, malformed requests, repository failures, and mismatches. Its activation preflight evaluates a disabled installation as a local candidate without changing persisted state. The repository must authenticate records and serve actions from a trusted catalog.

## Missions 007–008: signatures and trusted keys

- `src/signed-manifest.js` verifies Ed25519 signatures over exact manifest bytes.
- `src/trusted-keyring.js` checks an immutable snapshot of authenticated key records, including key ID, purpose, status, and validity window.
- `src/package-integrity.js` compares package bytes with a canonical SHA-256 digest.

The caller must authenticate and securely distribute key records. Key rotation, revocation propagation, rollback protection, and emergency replacement are not implemented.

## Mission 009: proposed manifest contract (schema 1)

`src/manifest-validator.js` validates the schema 1 manifest: reverse-domain plugin ID, semantic version, SHA-256 package digest, and 1–32 unique permission identifiers. It also accepts an optional signed `actions` catalog (up to 64 entries), where each action has a unique ID and a bounded, unique `requiredPermissions` list. Optional display metadata is bounded, identifiers and versions are capped at 128 characters, and unknown top-level/action fields are rejected. The JSON Schema is maintained in `katia-plugin-docs/specs/plugin-manifest-v1.schema.json` and adoption remains pending.

This remains a **proposed contract**, not a description of the current Store, SDK, Worker, or D1 schema. It must be reconciled with their actual data model before integration. Permission names are checked syntactically only; this module does not define or grant them. A manifest without `actions` may still be installed, but it declares no callable actions.

## Mission 010: isolated package verification pipeline

`src/package-verification.js` composes the existing primitives into one fail-closed verification step. It:

1. Validates input types and enforces manifest (64 KiB) and package (25 MiB) size limits.
2. Copies the supplied byte arrays to stable snapshots.
3. Verifies the signature using the supplied trusted keyring **before parsing**.
4. Parses the exact verified manifest bytes as strict UTF-8 JSON.
5. Validates the parsed manifest against proposed schema 1.
6. Verifies the package bytes against the signed SHA-256 digest.

A successful result means only that the supplied bytes passed these checks under the supplied keyring. It does **not** install, enable, unpack, import, or execute the package. The keyring must itself come from an authenticated source; this module does not download artifacts or establish registry trust.

## Verification order

1. Obtain an authenticated key registry and build the trusted keyring.
2. Acquire manifest bytes, signature, key ID, and package bytes through a controlled transport.
3. Call `verifyPluginPackage` and proceed only on `valid: true`.
4. Hand verified bytes to a future, separately reviewed installation stage.

The current verification function is an isolated library primitive. It is not connected to a package installation pipeline, Worker, D1 database, Store, or plugin execution boundary. No plugin code is executed or sandboxed.

## Mission 011: isolated installation lifecycle simulation

`src/install-simulation.js` coordinates a proposed install/activation lifecycle using injected verification, repository, and permission-gate dependencies. It binds the verified manifest identity and digest to trusted plugin/approval records, limits grants to manifest permissions and trusted requested permissions, compares the trusted action catalog with the signed manifest declarations, and creates installations **disabled**.

Activation is separate and requires explicit consent. The permission gate first evaluates a local enabled-candidate without mutating stored state; only after that preflight succeeds does the coordinator request the state change. This avoids exposing a temporarily enabled installation during authorization. Repository errors fail closed. The repository still needs an atomic compare-and-set/transaction that rechecks approval and package identity at commit time to prevent races with revocation or concurrent updates.

This is an orchestration prototype, not a production installer. It does not extract archives, write to D1, authenticate repository responses, execute plugin code, or provide a sandbox. Production integration requires authenticated records, durable/atomic state transitions, and stronger transactional handling for rollback and concurrency.

## Mission 012: end-to-end lifecycle integration harness

`test/helpers/memory-repository.js` supplies a test-only in-memory repository adapter with cloned reads, duplicate-install rejection, and refusal to enable unknown installations. It is not a production storage adapter.

`test/integration/install-lifecycle.integration.test.js` composes the actual Ed25519 keyring, signed package verifier, permission gate, and install coordinator. It exercises the full path from signed package bytes through disabled installation, explicit consent, action authorization, denial rollback, tamper rejection, approval checks, permission denial, duplicate installation, and unknown actions.

These integration tests use deterministic local fixtures and in-memory state. They also verify that activation preflight does not expose a temporarily enabled record and that action records are plugin-scoped. They do not prove registry authenticity, persistence, concurrency safety, Worker/D1 compatibility, archive extraction safety, or sandbox isolation.

## Mission 013: metadata-only ZIP archive inspection

`src/archive-inspector.js` inspects ZIP central-directory and local-header metadata without extracting or decompressing content. It rejects unsafe paths (traversal, absolute paths, drive paths, backslashes, control characters, reserved device names), duplicate/case-colliding paths, file/directory prefix conflicts, symlinks, special files, privileged Unix mode bits, and Windows reparse points, encryption, unsupported compression features, ZIP64, malformed local/central metadata, overlapping entries, and resource-limit violations.

Default limits: 25 MiB archive, 500 entries, 5 MiB per file, 50 MiB total uncompressed size, 100:1 compression ratio, 1,024-byte paths, 255-byte path segments, and 16 path segments. Paths are checked for NFC-normalized, case-insensitive collisions and Windows trailing-dot/space hazards. Limits can be tightened by the caller.

**Important boundary:** this is metadata inspection only. It does not decompress data, verify CRCs, extract files, prevent runtime races, or sandbox content. A future extractor must independently enforce the inspected path and size constraints while writing into a fresh isolated directory, reject links, use exclusive file creation, and verify actual byte counts and hashes during extraction. This module is not an installer and is not connected to production.

## Mission 014: combined signed-package and archive verification

`src/plugin-package-verification.js` composes the signed manifest/package digest verifier with the metadata-only ZIP inspector. It copies the manifest and package bytes first, then verifies signature, schema and digest, and finally inspects archive metadata against the same package snapshot. It returns a verified manifest, digest, and bounded archive-entry summary only when both stages pass.

This is still a pre-install verification stage. It does not decompress, extract, verify CRC payloads, write files, or execute plugin code. The archive inspector's limits and all caveats continue to apply. The test ZIP builder under `test/helpers` exists only to produce deterministic fixtures and is not production code.

## Mission 015: bounded in-memory ZIP extraction

`src/archive-extraction.js` re-runs the ZIP metadata inspection, then decompresses stored/deflated entries into bounded memory buffers only. It checks actual output length and CRC-32 against the central-directory metadata and rejects malformed streams or mismatches. The inspector now also rejects stored entries whose compressed and uncompressed sizes disagree.

This module does **not** write to disk, create directories, set filesystem permissions, load modules, or execute code. It is a bounded testable extraction primitive, not a production installer. CPU exhaustion, process isolation, durable staging, atomic activation, and independent security review remain necessary before production use.

## Mission 016: verified in-memory package preparation

`src/plugin-package-preparation.js` composes the signed manifest/package verifier, ZIP metadata inspection, and bounded in-memory decompression. It snapshots caller-owned bytes, rejects cryptographic or archive-policy failures, decompresses only within the inspector's per-file/total limits, and verifies actual byte counts and CRC-32 values.

The result is a set of file buffers plus the verified manifest and digest. This design intentionally holds the archive and decompressed files in memory and makes defensive copies; it is a testable prototype, not a memory-optimized Cloudflare Worker implementation. A production edge adapter needs streaming acquisition/extraction and stricter per-request memory/CPU budgets. It is **not** an installed plugin: the module does not write to disk, import modules, execute scripts, register capabilities, or activate plugins. Production use still requires a trusted persistent repository, transactional activation, process isolation, resource/time limits, and an independent security review.

The end-to-end lifecycle test now uses this preparation pipeline before the in-memory repository simulation.

## Mission 017: permission-gated host action dispatch

`src/action-dispatcher.js` dispatches only to explicitly registered host-owned handlers. Each invocation validates a bounded JSON-only input, asks the permission gate again, then calls the matching host handler with a frozen sanitized copy. Handler errors are hidden and output is also constrained to bounded JSON.

The dispatcher does not load, import, or execute code from plugin packages. A plugin manifest can request permissions and describe actions, but the executable implementation remains host-owned and explicitly registered. The dispatcher does not enforce handler timeouts or isolate host handlers; those handlers still need their own resource controls. This is a deliberate trust boundary, not a general-purpose arbitrary-code plugin sandbox.

The end-to-end integration test now proves that a disabled installation cannot invoke the host handler, while an activated installation with granted permission can dispatch through the permission gate. The signed action catalog is checked against the trusted plugin record and action record before dispatch.

## Run checks

Requires Node.js 22 or newer.

```sh
npm run check
npm test
```

## Remaining work before production

- Reconcile and publish a canonical manifest contract across Store, SDK, API, and Runtime.
- Authenticate key registry distribution; implement rotation, revocation propagation, rollback protection, and emergency replacement.
- Build a controlled package acquisition and installation pipeline, including archive path and extraction limits.
- Implement an authenticated repository adapter and bind authorization to the verified package identity.
- Validate action inputs and enforce resource/time limits at every execution boundary.
- Add integration tests against a disposable test database and staging service.
- Obtain independent security review before any production rollout.

No deployed Worker, D1 database, plugin store, or live Katia environment is modified by these missions.
