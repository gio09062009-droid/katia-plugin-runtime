import test from "node:test";
import assert from "node:assert/strict";
import { evaluatePluginPermission } from "../src/permission-policy.js";

const validInput = () => ({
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
  action: {
    id: "profile.lookup",
    requiredPermissions: ["profile.read"]
  }
});

test("allows an approved, enabled action within granted permissions", () => {
  assert.deepEqual(evaluatePluginPermission(validInput()), {
    allowed: true,
    reason: "authorized"
  });
});

test("denies missing input and missing records", () => {
  assert.equal(evaluatePluginPermission(null).reason, "invalid_input");
  assert.equal(evaluatePluginPermission({}).reason, "missing_record");
});

test("denies disabled installations", () => {
  const input = validInput();
  input.installation.enabled = false;
  assert.equal(evaluatePluginPermission(input).reason, "installation_disabled");
});

test("denies plugins or approval records that are not approved", () => {
  const pluginInput = validInput();
  pluginInput.plugin.status = "pending";
  assert.equal(evaluatePluginPermission(pluginInput).reason, "plugin_not_approved");

  const approvalInput = validInput();
  approvalInput.approval.status = "revoked";
  assert.equal(evaluatePluginPermission(approvalInput).reason, "plugin_not_approved");
});

test("denies plugin, version, or package hash mismatches", () => {
  for (const mutate of [
    (input) => { input.installation.pluginId = "other.plugin"; },
    (input) => { input.approval.version = "9.9.9"; },
    (input) => { input.installation.hash = "sha256:untrusted"; }
  ]) {
    const input = validInput();
    mutate(input);
    assert.equal(evaluatePluginPermission(input).reason, "identity_mismatch");
  }
});

test("denies grants that exceed the plugin's requested permissions", () => {
  const input = validInput();
  input.installation.grantedPermissions.push("system.admin");
  assert.equal(evaluatePluginPermission(input).reason, "grant_exceeds_request");
});

test("denies actions absent from the signed manifest catalog", () => {
  const input = validInput();
  input.action.id = "profile.delete";
  assert.equal(evaluatePluginPermission(input).reason, "action_not_declared");
});

test("denies action records whose permissions differ from the signed manifest", () => {
  const input = validInput();
  input.action.requiredPermissions = ["chat.reply"];
  assert.equal(evaluatePluginPermission(input).reason, "action_manifest_mismatch");
});

test("denies malformed signed action catalogs", () => {
  const input = validInput();
  input.plugin.actions = [{ id: "profile.lookup", requiredPermissions: ["profile.read", "profile.read"] }];
  assert.equal(evaluatePluginPermission(input).reason, "invalid_action_catalog");
});

test("denies an action when a required permission was not granted", () => {
  const input = validInput();
  input.action.requiredPermissions = ["storage.read"];
  input.plugin.actions[0].requiredPermissions = ["storage.read"];
  assert.equal(evaluatePluginPermission(input).reason, "permission_not_granted");
});

test("denies sparse permission and action declaration arrays", () => {
  const input = validInput();
  input.plugin.requestedPermissions = new Array(1);
  assert.equal(evaluatePluginPermission(input).reason, "invalid_permission_list");
  const next = validInput();
  next.plugin.actions = new Array(1);
  assert.equal(evaluatePluginPermission(next).reason, "invalid_action_catalog");
});

test("denies malformed permission lists and duplicate entries", () => {
  for (const mutate of [
    (input) => { input.plugin.requestedPermissions = "profile.read"; },
    (input) => { input.installation.grantedPermissions = ["profile.read", "profile.read"]; },
    (input) => { input.action.requiredPermissions = ["" ]; },
    (input) => { input.action.requiredPermissions = [" profile.read"]; }
  ]) {
    const input = validInput();
    mutate(input);
    assert.equal(evaluatePluginPermission(input).reason, "invalid_permission_list");
  }
});


test("denies identity strings padded with whitespace", () => {
  const input = validInput();
  input.plugin.id = " example.plugin";
  assert.equal(evaluatePluginPermission(input).reason, "invalid_plugin_identity");
});

test("allows an action requiring no permissions when all records are valid", () => {
  const input = validInput();
  input.action.requiredPermissions = [];
  input.plugin.actions[0].requiredPermissions = [];
  assert.equal(evaluatePluginPermission(input).allowed, true);
});
