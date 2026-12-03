import test from "node:test";
import assert from "node:assert/strict";
import { createPermissionGate } from "../src/permission-gate.js";

const principal = {
  issuer: "https://identity.example.test",
  subject: "user-123"
};

const records = () => ({
  installation: {
    enabled: true,
    pluginId: "example.plugin",
    ownerIssuer: principal.issuer,
    ownerSubject: principal.subject,
    version: "1.2.0",
    hash: "sha256:trusted-package",
    grantedPermissions: ["profile.read", "chat.reply"]
  },
  plugin: {
    id: "example.plugin",
    version: "1.2.0",
    hash: "sha256:trusted-package",
    status: "approved",
    requestedPermissions: ["profile.read", "chat.reply", "storage.read"]
  },
  approval: {
    pluginId: "example.plugin",
    version: "1.2.0",
    hash: "sha256:trusted-package",
    status: "approved"
  },
  action: { id: "profile.lookup", requiredPermissions: ["profile.read"] }
});

const makeRepository = (data = records()) => ({
  getInstallation: async () => data.installation,
  getPlugin: async () => data.plugin,
  getApproval: async () => data.approval,
  getAction: async () => data.action
});

const request = (overrides = {}) => ({
  principal,
  pluginId: "example.plugin",
  actionId: "profile.lookup",
  ...overrides
});

test("authorizes using records for the authenticated user and installed version", async () => {
  const gate = createPermissionGate(makeRepository());
  assert.deepEqual(await gate.authorize(request()), {
    allowed: true,
    reason: "authorized",
    pluginVersion: "1.2.0",
    packageSha256: "sha256:trusted-package"
  });
});

test("scopes installation lookup to issuer, subject, and plugin", async () => {
  let lookup;
  const repository = makeRepository();
  repository.getInstallation = async (args) => {
    lookup = args;
    return records().installation;
  };
  const gate = createPermissionGate(repository);

  await gate.authorize(request());
  assert.deepEqual(lookup, {
    issuer: principal.issuer,
    subject: principal.subject,
    pluginId: "example.plugin"
  });
});

test("loads plugin, approval, and action by the installed immutable version", async () => {
  const calls = {};
  const repository = makeRepository();
  repository.getPlugin = async (args) => {
    calls.plugin = args;
    return records().plugin;
  };
  repository.getApproval = async (args) => {
    calls.approval = args;
    return records().approval;
  };
  repository.getAction = async (args) => {
    calls.action = args;
    return records().action;
  };
  const gate = createPermissionGate(repository);

  await gate.authorize(request());
  assert.deepEqual(calls, {
    plugin: { pluginId: "example.plugin", version: "1.2.0" },
    approval: {
      pluginId: "example.plugin",
      version: "1.2.0",
      packageSha256: "sha256:trusted-package"
    },
    action: {
      pluginId: "example.plugin",
      version: "1.2.0",
      actionId: "profile.lookup"
    }
  });
});

test("denies missing or malformed principal before repository access", async () => {
  let calls = 0;
  const repository = Object.fromEntries([
    "getInstallation", "getPlugin", "getApproval", "getAction"
  ].map((name) => [name, async () => { calls += 1; return {}; }]));
  const gate = createPermissionGate(repository);

  assert.equal((await gate.authorize(request({ principal: null }))).reason, "invalid_request");
  assert.equal((await gate.authorize(request({
    principal: { issuer: " ", subject: "user-123" }
  }))).reason, "invalid_request");
  assert.equal(calls, 0);
});

test("denies invalid request identifiers before repository access", async () => {
  let calls = 0;
  const repository = Object.fromEntries([
    "getInstallation", "getPlugin", "getApproval", "getAction"
  ].map((name) => [name, async () => { calls += 1; return {}; }]));
  const gate = createPermissionGate(repository);

  assert.equal((await gate.authorize(request({ pluginId: " example.plugin" }))).reason, "invalid_request");
  assert.equal(calls, 0);
});

test("denies missing installation without loading any other records", async () => {
  let secondaryCalls = 0;
  const repository = makeRepository();
  repository.getInstallation = async () => null;
  repository.getPlugin = async () => { secondaryCalls += 1; return records().plugin; };
  repository.getApproval = async () => { secondaryCalls += 1; return records().approval; };
  repository.getAction = async () => { secondaryCalls += 1; return records().action; };
  const gate = createPermissionGate(repository);

  assert.equal((await gate.authorize(request())).reason, "trusted_record_missing");
  assert.equal(secondaryCalls, 0);
});

test("denies when installation belongs to a different subject", async () => {
  const data = records();
  data.installation.ownerSubject = "another-user";
  let secondaryCalls = 0;
  const repository = makeRepository(data);
  repository.getPlugin = async () => { secondaryCalls += 1; return data.plugin; };
  const gate = createPermissionGate(repository);
  assert.equal((await gate.authorize(request())).reason, "installation_owner_mismatch");
  assert.equal(secondaryCalls, 0);
});

test("denies when installation belongs to a different issuer", async () => {
  const data = records();
  data.installation.ownerIssuer = "https://other-issuer.example";
  const gate = createPermissionGate(makeRepository(data));
  assert.equal((await gate.authorize(request())).reason, "installation_owner_mismatch");
});

test("denies when installation record does not match requested plugin", async () => {
  const data = records();
  data.installation.pluginId = "another.plugin";
  const gate = createPermissionGate(makeRepository(data));
  assert.equal((await gate.authorize(request())).reason, "installation_plugin_mismatch");
});

test("denies invalid installed version or digest before secondary lookups", async () => {
  const data = records();
  data.installation.version = " ";
  let secondaryCalls = 0;
  const repository = makeRepository(data);
  repository.getPlugin = async () => { secondaryCalls += 1; return data.plugin; };
  const gate = createPermissionGate(repository);
  assert.equal((await gate.authorize(request())).reason, "invalid_installation_identity");
  assert.equal(secondaryCalls, 0);
});

test("denies when any version-scoped trusted record is missing", async () => {
  const repository = makeRepository();
  repository.getApproval = async () => null;
  const gate = createPermissionGate(repository);
  assert.equal((await gate.authorize(request())).reason, "trusted_record_missing");
});

test("denies when returned plugin does not match the requested plugin", async () => {
  const data = records();
  data.plugin.id = "another.plugin";
  const gate = createPermissionGate(makeRepository(data));
  assert.equal((await gate.authorize(request())).reason, "plugin_request_mismatch");
});

test("denies when returned action does not match the requested action", async () => {
  const data = records();
  data.action.id = "profile.delete";
  const gate = createPermissionGate(makeRepository(data));
  assert.equal((await gate.authorize(request())).reason, "action_request_mismatch");
});

test("denies when the requested action needs an ungranted permission", async () => {
  const data = records();
  data.action.requiredPermissions = ["storage.write"];
  const gate = createPermissionGate(makeRepository(data));
  assert.equal((await gate.authorize(request())).reason, "permission_not_granted");
});

test("denies on repository errors without exposing internal details", async () => {
  const repository = makeRepository();
  repository.getApproval = async () => { throw new Error("database secret"); };
  const gate = createPermissionGate(repository);
  assert.deepEqual(await gate.authorize(request()), {
    allowed: false,
    reason: "trusted_record_unavailable"
  });
});

test("requires the complete repository contract", () => {
  assert.throws(() => createPermissionGate({}), {
    name: "TypeError",
    message: "repository_contract_invalid"
  });
});
