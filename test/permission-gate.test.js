import test from "node:test";
import assert from "node:assert/strict";
import { createPermissionGate } from "../src/permission-gate.js";

const records = () => ({
  installation: {
    enabled: true,
    pluginId: "example.plugin",
    version: "1.2.0",
    hash: "sha256:trusted-package",
    grantedPermissions: ["profile.read", "chat.reply"]
  },
  plugin: {
    id: "example.plugin",
    version: "1.2.0",
    hash: "sha256:trusted-package",
    status: "approved",
    requestedPermissions: ["profile.read", "chat.reply", "storage.read"],
    actions: [{ id: "profile.lookup", requiredPermissions: ["profile.read"] }]
  },
  approval: {
    pluginId: "example.plugin",
    version: "1.2.0",
    hash: "sha256:trusted-package",
    status: "approved"
  },
  action: { id: "profile.lookup", pluginId: "example.plugin", requiredPermissions: ["profile.read"] }
});

const makeRepository = (data = records()) => ({
  getInstallation: async () => data.installation,
  getPlugin: async () => data.plugin,
  getApproval: async () => data.approval,
  getAction: async () => data.action
});

test("authorizes using records loaded by the injected repository", async () => {
  const gate = createPermissionGate(makeRepository());
  assert.deepEqual(await gate.authorize({
    pluginId: "example.plugin",
    actionId: "profile.lookup"
  }), { allowed: true, reason: "authorized" });
});

test("denies invalid request identifiers and null request before repository access", async () => {
  let calls = 0;
  const repository = Object.fromEntries([
    "getInstallation", "getPlugin", "getApproval", "getAction"
  ].map((name) => [name, async () => { calls += 1; return {}; }]));
  const gate = createPermissionGate(repository);

  assert.equal((await gate.authorize(null)).reason, "invalid_request");
  assert.equal((await gate.authorize({
    pluginId: " example.plugin",
    actionId: "profile.lookup"
  })).reason, "invalid_request");
  assert.equal(calls, 0);
});

test("rejects control characters in plugin and action identifiers", async () => {
  let calls = 0;
  const repository = Object.fromEntries([
    "getInstallation", "getPlugin", "getApproval", "getAction"
  ].map((name) => [name, async () => { calls++; return {}; }]));
  const gate = createPermissionGate(repository);
  assert.equal((await gate.authorize({
    pluginId: "example.plugin\u0000evil", actionId: "profile.lookup"
  })).reason, "invalid_request");
  assert.equal((await gate.authorize({
    pluginId: "example.plugin", actionId: "profile.\u007flookup"
  })).reason, "invalid_request");
  assert.equal(calls, 0);
});

test("denies when any trusted record is missing", async () => {
  const data = records();
  data.approval = null;
  const gate = createPermissionGate(makeRepository(data));
  assert.equal((await gate.authorize({
    pluginId: "example.plugin",
    actionId: "profile.lookup"
  })).reason, "trusted_record_missing");
});

test("denies when returned plugin does not match the requested plugin", async () => {
  const data = records();
  data.plugin.id = "another.plugin";
  const gate = createPermissionGate(makeRepository(data));
  assert.equal((await gate.authorize({
    pluginId: "example.plugin",
    actionId: "profile.lookup"
  })).reason, "plugin_request_mismatch");
});

test("denies when returned action does not match the requested action", async () => {
  const data = records();
  data.action.id = "profile.delete";
  const gate = createPermissionGate(makeRepository(data));
  assert.equal((await gate.authorize({
    pluginId: "example.plugin",
    actionId: "profile.lookup"
  })).reason, "action_request_mismatch");
});

test("denies when action belongs to a different plugin", async () => {
  const data = records();
  data.action.pluginId = "another.plugin";
  const gate = createPermissionGate(makeRepository(data));
  assert.equal((await gate.authorize({
    pluginId: "example.plugin",
    actionId: "profile.lookup"
  })).reason, "action_plugin_mismatch");
});

test("activation authorization evaluates a disabled candidate without mutating storage", async () => {
  const data = records();
  data.installation.enabled = false;
  const gate = createPermissionGate(makeRepository(data));
  assert.deepEqual(await gate.authorizeActivation({
    pluginId: "example.plugin", actionId: "profile.lookup"
  }), { allowed: true, reason: "authorized" });
  assert.equal(data.installation.enabled, false);
});

test("activation authorization rejects an already enabled installation", async () => {
  const gate = createPermissionGate(makeRepository(records()));
  assert.equal((await gate.authorizeActivation({
    pluginId: "example.plugin", actionId: "profile.lookup"
  })).reason, "installation_not_disabled");
});

test("denies when the requested action needs an ungranted permission", async () => {
  const data = records();
  data.action.requiredPermissions = ["storage.write"];
  data.plugin.actions[0].requiredPermissions = ["storage.write"];
  const gate = createPermissionGate(makeRepository(data));
  assert.equal((await gate.authorize({
    pluginId: "example.plugin",
    actionId: "profile.lookup"
  })).reason, "permission_not_granted");
});

test("denies on repository errors without exposing internal details", async () => {
  const repository = makeRepository();
  repository.getApproval = async () => { throw new Error("database secret"); };
  const gate = createPermissionGate(repository);
  assert.deepEqual(await gate.authorize({
    pluginId: "example.plugin",
    actionId: "profile.lookup"
  }), { allowed: false, reason: "trusted_record_unavailable" });
});

test("requires the complete repository contract", () => {
  assert.throws(() => createPermissionGate({}), {
    name: "TypeError",
    message: "repository_contract_invalid"
  });
});
