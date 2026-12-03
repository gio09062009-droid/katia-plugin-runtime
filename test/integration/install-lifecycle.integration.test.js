import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { createTrustedKeyring } from "../../src/trusted-keyring.js";
import { prepareVerifiedPluginPackage } from "../../src/plugin-package-preparation.js";
import { createPermissionGate } from "../../src/permission-gate.js";
import { createInstallSimulation } from "../../src/install-simulation.js";
import { createActionDispatcher } from "../../src/action-dispatcher.js";
import { createMemoryRepository } from "../helpers/memory-repository.js";
import { createZipFixture } from "../helpers/zip-fixture.js";

const NOW = 1_800_000_000_000;
const KEY_ID = "katia-integration-key";
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
const packageBytes = createZipFixture([{ name: "plugin.js", data: "fixture bytes; never executed" }]);
const packageDigest = "sha256:" + createHash("sha256").update(packageBytes).digest("hex");
const manifest = {
  schema: 1,
  pluginId: "com.katia.integration",
  version: "1.0.0",
  packageDigest,
  permissions: ["katia.memory.read", "katia.ui.notify"],
  actions: [{ id: "notify", requiredPermissions: ["katia.ui.notify"] }]
};
const manifestBytes = Buffer.from(JSON.stringify(manifest));
const signatureBase64 = sign(null, manifestBytes, privateKey).toString("base64");
const keyring = createTrustedKeyring({
  now: () => NOW,
  keys: [{
    keyId: KEY_ID, algorithm: "Ed25519", publicKeyPem, status: "active",
    purpose: "manifest-signing", notBefore: NOW - 1000, notAfter: NOW + 1000
  }]
});

function setup({ pluginStatus = "approved", approvalStatus = "approved",
  requestedPermissions = manifest.permissions } = {}) {
  const repository = createMemoryRepository({
    plugins: [{
      id: manifest.pluginId, version: manifest.version, hash: packageDigest,
      status: pluginStatus, requestedPermissions, actions: manifest.actions
    }],
    approvals: [{
      pluginId: manifest.pluginId, version: manifest.version, hash: packageDigest,
      status: approvalStatus
    }],
    actions: [{ id: "notify", pluginId: manifest.pluginId, requiredPermissions: ["katia.ui.notify"] }]
  });
  const permissionGate = createPermissionGate(repository);
  const flow = createInstallSimulation({
    verifyPackage: (input) => prepareVerifiedPluginPackage({ ...input, keyring }),
    repository,
    permissionGate
  });
  const packageInput = { manifestBytes, signatureBase64, keyId: KEY_ID, packageBytes };
  return { repository, permissionGate, flow, packageInput };
}

test("activation preflight does not expose an enabled installation", async () => {
  const { repository, permissionGate, flow, packageInput } = setup();
  assert.equal((await flow.install({ packageInput, grantedPermissions: ["katia.ui.notify"] })).ok, true);
  assert.equal((await permissionGate.authorizeActivation({
    pluginId: manifest.pluginId, actionId: "notify"
  })).allowed, true);
  assert.equal(repository.snapshot().installations[0].enabled, false);
});

test("full signed package lifecycle: verify, install disabled, consent, authorize", async () => {
  const { repository, permissionGate, flow, packageInput } = setup();
  const installed = await flow.install({
    packageInput, grantedPermissions: ["katia.ui.notify"]
  });
  assert.equal(installed.ok, true);
  assert.equal(installed.installation.enabled, false);
  let hostCalls = 0;
  const dispatcher = createActionDispatcher({
    permissionGate,
    handlers: [{
      pluginId: manifest.pluginId,
      actionId: "notify",
      async handler({ input }) {
        hostCalls++;
        return { delivered: true, text: input.text };
      }
    }]
  });
  assert.equal((await permissionGate.authorize({
    pluginId: manifest.pluginId, actionId: "notify"
  })).reason, "installation_disabled");
  assert.equal((await dispatcher.dispatch({
    pluginId: manifest.pluginId, actionId: "notify", input: { text: "before activation" }
  })).reason, "action_not_authorized");
  assert.equal(hostCalls, 0);

  assert.equal((await flow.activate({
    pluginId: manifest.pluginId, actionId: "notify", consent: false
  })).reason, "explicit_consent_required");

  const activated = await flow.activate({
    pluginId: manifest.pluginId, actionId: "notify", consent: true
  });
  assert.equal(activated.ok, true);
  assert.equal(activated.enabled, true);
  assert.equal((await permissionGate.authorize({
    pluginId: manifest.pluginId, actionId: "notify"
  })).allowed, true);
  const dispatched = await dispatcher.dispatch({
    pluginId: manifest.pluginId, actionId: "notify", input: { text: "after activation" }
  });
  assert.equal(dispatched.ok, true);
  assert.equal(dispatched.result.text, "after activation");
  assert.equal(hostCalls, 1);
  assert.equal(repository.snapshot().installations[0].enabled, true);
});

test("tampered package is rejected before any installation record exists", async () => {
  const { repository, flow, packageInput } = setup();
  const tampered = { ...packageInput, packageBytes: Buffer.from("tampered bytes") };
  const result = await flow.install({ packageInput: tampered, grantedPermissions: [] });
  assert.equal(result.reason, "package_not_verified");
  assert.equal(repository.snapshot().installations.length, 0);
});

test("invalid signature is rejected before trusted repository lookup is used", async () => {
  const { repository, flow, packageInput } = setup();
  const result = await flow.install({
    packageInput: { ...packageInput, signatureBase64: Buffer.alloc(64).toString("base64") },
    grantedPermissions: []
  });
  assert.equal(result.reason, "package_not_verified");
  assert.equal(repository.snapshot().installations.length, 0);
});

test("unapproved and revoked plugins cannot be installed", async () => {
  for (const options of [{ pluginStatus: "pending" }, { approvalStatus: "revoked" }]) {
    const { repository, flow, packageInput } = setup(options);
    const result = await flow.install({ packageInput, grantedPermissions: [] });
    assert.equal(result.reason, "plugin_not_approved");
    assert.equal(repository.snapshot().installations.length, 0);
  }
});

test("permissions not granted block action authorization and roll back activation", async () => {
  const { repository, flow, packageInput, permissionGate } = setup();
  const installed = await flow.install({ packageInput, grantedPermissions: [] });
  assert.equal(installed.ok, true);
  const result = await flow.activate({
    pluginId: manifest.pluginId, actionId: "notify", consent: true
  });
  assert.equal(result.reason, "activation_authorization_denied");
  assert.equal(repository.snapshot().installations[0].enabled, false);
  assert.equal((await permissionGate.authorize({
    pluginId: manifest.pluginId, actionId: "notify"
  })).reason, "installation_disabled");
});

test("duplicate installation is rejected and does not overwrite existing consent", async () => {
  const { repository, flow, packageInput } = setup();
  assert.equal((await flow.install({ packageInput, grantedPermissions: [] })).ok, true);
  const second = await flow.install({ packageInput, grantedPermissions: ["katia.ui.notify"] });
  assert.equal(second.reason, "installation_repository_unavailable");
  assert.deepEqual(repository.snapshot().installations[0].grantedPermissions, []);
});

test("unknown action cannot be activated", async () => {
  const { repository, flow, packageInput } = setup();
  assert.equal((await flow.install({ packageInput, grantedPermissions: ["katia.ui.notify"] })).ok, true);
  const result = await flow.activate({
    pluginId: manifest.pluginId, actionId: "not-in-catalog", consent: true
  });
  assert.equal(result.reason, "activation_authorization_denied");
  assert.equal(repository.snapshot().installations[0].enabled, false);
});
