# katia-plugin-runtime

Isolated runtime policy primitives for the Katia plugin ecosystem.

## Mission 005: permission policy foundation

This repository currently contains a **standalone permission evaluator**. It is not connected to a deployed Worker, D1 database, plugin store, or live plugin execution.

The evaluator in `src/permission-policy.js` uses a fail-closed policy. It allows an action only when:

- The installation is explicitly enabled.
- Both the plugin record and approval record are approved.
- Plugin ID, version, and package hash match across the records.
- Granted permissions are a subset of requested permissions.
- Every permission required by the action is granted.

Missing, malformed, or inconsistent data is denied. The evaluator is pure: it does not fetch records, verify signatures, execute plugin code, or establish that supplied records are trustworthy. The caller must authenticate and validate the source of those records.

## Run checks

Requires Node.js 22 or newer.

```sh
npm run check
npm test
```

## Important limitations

This is a policy primitive, not a sandbox or a complete security boundary. Before production use, the calling runtime must securely load trusted approval and installation records, verify package integrity, validate action inputs, enforce resource limits, and apply this policy at every action boundary. Integration and runtime security testing are not yet implemented.
