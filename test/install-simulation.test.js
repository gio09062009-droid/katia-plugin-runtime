import test from "node:test";
import assert from "node:assert/strict";
import { createInstallSimulation } from "../src/install-simulation.js";

const manifest = { schema: 1, pluginId: "com.katia.demo", version: "1.2.3",
  packageDigest: "sha256:" + "a".repeat(64), permissions: ["katia.memory.read", "katia.ui.notify"],
  actions: [{ id: "notify", requiredPermissions: ["katia.ui.notify"] }] };

function setup(options = {}) {
  const state = { enabled: false, created: 0 };
  const repository = {
    async getPlugin(id) { return { id, version: manifest.version,
      hash: options.pluginHash ?? manifest.packageDigest, status: options.pluginStatus ?? "approved",
      requestedPermissions: options.requestedPermissions ?? manifest.permissions,
      actions: options.actions ?? manifest.actions }; },
    async getApproval(pluginId) { return { pluginId, version: manifest.version,
      hash: options.approvalHash ?? manifest.packageDigest, status: options.approvalStatus ?? "approved" }; },
    async createInstallation(record) { state.created++; state.enabled = record.enabled; return { ...record }; },
    async setInstallationEnabled(_id, enabled) { state.enabled = enabled; return { enabled }; }
  };
  const permissionGate = { async authorizeActivation() {
    return typeof options.authorize === "function" ? options.authorize(state) :
      (options.authorize ?? { allowed: true });
  }};
  const flow = createInstallSimulation({
    async verifyPackage() { return options.verified === false ? { valid: false } :
      { valid: true, manifest, packageDigest: manifest.packageDigest }; },
    repository, permissionGate
  });
  return { flow, state };
}

test("verified package is installed disabled by default", async () => {
  const { flow, state } = setup();
  const result = await flow.install({ packageInput: {}, grantedPermissions: ["katia.memory.read"] });
  assert.equal(result.ok, true); assert.equal(result.installation.enabled, false);
  assert.equal(state.enabled, false); assert.equal(state.created, 1);
});
test("unverified package is never recorded", async () => {
  const { flow, state } = setup({ verified: false });
  assert.equal((await flow.install({ grantedPermissions: [] })).reason, "package_not_verified");
  assert.equal(state.created, 0);
});
test("verification result digest must match its manifest", async () => {
  const state = { created: 0 };
  const repository = {
    async getPlugin() { return {}; }, async getApproval() { return {}; },
    async createInstallation() { state.created++; return { enabled: false }; },
    async setInstallationEnabled() { return { enabled: false }; }
  };
  const flow = createInstallSimulation({
    verifyPackage: async () => ({ valid: true, manifest, packageDigest: "sha256:" + "f".repeat(64) }),
    repository, permissionGate: { async authorizeActivation() { return { allowed: true }; } }
  });
  assert.equal((await flow.install({ grantedPermissions: [] })).reason, "verified_manifest_invalid");
  assert.equal(state.created, 0);
});
test("grants outside manifest are denied", async () => {
  const { flow, state } = setup();
  assert.equal((await flow.install({ grantedPermissions: ["katia.files.write"] })).reason, "grant_exceeds_manifest");
  assert.equal(state.created, 0);
});
test("manifest permissions must fit trusted plugin request", async () => {
  const { flow, state } = setup({ requestedPermissions: ["katia.memory.read"] });
  assert.equal((await flow.install({ grantedPermissions: [] })).reason, "manifest_permission_mismatch");
  assert.equal(state.created, 0);
});
test("unapproved and revoked records are denied", async () => {
  for (const options of [{ pluginStatus: "pending" }, { approvalStatus: "revoked" }]) {
    const { flow, state } = setup(options);
    assert.equal((await flow.install({ grantedPermissions: [] })).reason, "plugin_not_approved");
    assert.equal(state.created, 0);
  }
});
test("trusted digest mismatch is denied", async () => {
  for (const options of [{ pluginHash: "sha256:" + "b".repeat(64) }, { approvalHash: "sha256:" + "c".repeat(64) }]) {
    const { flow, state } = setup(options);
    assert.equal((await flow.install({ grantedPermissions: [] })).reason, "trusted_identity_mismatch");
    assert.equal(state.created, 0);
  }
});
test("empty grants are accepted but installation remains disabled", async () => {
  const { flow, state } = setup();
  assert.equal((await flow.install({ grantedPermissions: [] })).ok, true);
  assert.equal(state.enabled, false);
});
test("activation requires explicit consent", async () => {
  const { flow, state } = setup();
  assert.equal((await flow.activate({ pluginId: manifest.pluginId, actionId: "notify", consent: false })).reason,
    "explicit_consent_required");
  assert.equal(state.enabled, false);
});
test("activation requires and passes permission gate", async () => {
  const { flow, state } = setup();
  const result = await flow.activate({ pluginId: manifest.pluginId, actionId: "notify", consent: true });
  assert.equal(result.ok, true); assert.equal(state.enabled, true);
});
test("denied authorization rolls activation back", async () => {
  const { flow, state } = setup({ authorize: { allowed: false } });
  assert.equal((await flow.activate({ pluginId: manifest.pluginId, actionId: "notify", consent: true })).reason,
    "activation_authorization_denied");
  assert.equal(state.enabled, false);
});
test("repository failures fail closed without leaking errors", async () => {
  const flow = createInstallSimulation({
    verifyPackage: async () => ({ valid: true, manifest, packageDigest: manifest.packageDigest }),
    repository: {
      async getPlugin() { throw new Error("private database details"); },
      async getApproval() { return {}; }, async createInstallation() { return {}; },
      async setInstallationEnabled() { throw new Error("private database details"); }
    },
    permissionGate: { async authorizeActivation() { return { allowed: true }; } }
  });
  assert.equal((await flow.install({ grantedPermissions: [] })).reason, "installation_repository_unavailable");
  assert.equal((await flow.activate({ pluginId: manifest.pluginId, actionId: "x", consent: true })).reason,
    "activation_repository_unavailable");
});
