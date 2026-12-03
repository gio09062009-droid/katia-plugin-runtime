import test from "node:test";
import assert from "node:assert/strict";
import { validatePluginManifest } from "../src/manifest-validator.js";

const digest = `sha256:${"a".repeat(64)}`;
const validManifest = () => ({
  schema: 1,
  pluginId: "com.katia.example",
  version: "1.2.3",
  packageDigest: digest,
  permissions: ["memory.read", "profile.basic"],
  actions: [{ id: "profile.lookup", requiredPermissions: ["profile.basic"] }],
  name: "Example plugin",
  description: "A harmless test fixture."
});

test("accepts a manifest that follows the v1 contract", () => {
  assert.deepEqual(validatePluginManifest(validManifest()), { valid: true, errors: [] });
});

test("rejects null, arrays, and non-object inputs", () => {
  for (const input of [null, [], "manifest", 4]) {
    assert.equal(validatePluginManifest(input).valid, false);
  }
});

test("rejects unsupported schema versions and unknown fields", () => {
  const manifest = { ...validManifest(), schema: 2, unexpected: true };
  const result = validatePluginManifest(manifest);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((entry) => entry.code === "unsupported_schema"));
  assert.ok(result.errors.some((entry) => entry.code === "unknown_field"));
});

test("rejects malformed plugin identifiers", () => {
  for (const pluginId of ["Example.Plugin", "../plugin", "plugin", "com..plugin", " com.plugin"]) {
    assert.ok(validatePluginManifest({ ...validManifest(), pluginId }).errors.some(
      (entry) => entry.path === "pluginId"
    ));
  }
});

test("accepts stable and prerelease semantic versions", () => {
  for (const version of ["0.1.0", "1.2.3-alpha.1", "2.0.0+build.7"]) {
    assert.equal(validatePluginManifest({ ...validManifest(), version }).valid, true);
  }
});

test("rejects non-canonical semantic versions", () => {
  for (const version of ["01.2.3", "1.02.3", "1.2", "v1.2.3", "1.2.3-01"]) {
    assert.ok(validatePluginManifest({ ...validManifest(), version }).errors.some(
      (entry) => entry.path === "version"
    ));
  }
});

test("requires a lowercase canonical SHA-256 package digest", () => {
  for (const packageDigest of ["", "sha1:" + "a".repeat(40), "sha256:" + "A".repeat(64), "sha256:" + "a".repeat(63)]) {
    assert.ok(validatePluginManifest({ ...validManifest(), packageDigest }).errors.some(
      (entry) => entry.path === "packageDigest"
    ));
  }
});

test("requires a bounded non-empty permission list", () => {
  for (const permissions of [[], "memory.read", Array(33).fill("memory.read")]) {
    assert.ok(validatePluginManifest({ ...validManifest(), permissions }).errors.some(
      (entry) => entry.path === "permissions"
    ));
  }
});

test("keeps action declarations optional for manifests with no callable actions", () => {
  const manifest = validManifest();
  delete manifest.actions;
  assert.equal(validatePluginManifest(manifest).valid, true);
});

test("accepts an empty action catalog and keeps it distinct from unknown fields", () => {
  assert.equal(validatePluginManifest({ ...validManifest(), actions: [] }).valid, true);
});

test("validates action IDs, unique declarations, and required permissions", () => {
  const invalidCases = [
    [{ id: "../unsafe", requiredPermissions: [] }],
    [{ id: "notify", requiredPermissions: ["profile.basic"] }, { id: "notify", requiredPermissions: [] }],
    [{ id: "notify", requiredPermissions: ["profile.basic", "profile.basic"] }],
    [{ id: "notify", requiredPermissions: ["../unsafe"] }],
    [{ id: "notify", requiredPermissions: ["system.admin"] }],
    [{ id: "notify", requiredPermissions: [], executable: "plugin.js" }]
  ];
  for (const actions of invalidCases) {
    assert.equal(validatePluginManifest({ ...validManifest(), actions }).valid, false);
  }
  assert.equal(validatePluginManifest({
    ...validManifest(), actions: [{ id: "notify", requiredPermissions: [] }]
  }).valid, true);
});

test("requires every action permission to be declared at manifest level", () => {
  const result = validatePluginManifest({
    ...validManifest(),
    permissions: ["profile.basic"],
    actions: [{ id: "admin", requiredPermissions: ["system.admin"] }]
  });
  assert.ok(result.errors.some((entry) => entry.code === "action_permission_not_declared"));
});

test("rejects action catalogs above the bounded size", () => {
  const actions = Array.from({ length: 65 }, (_, index) => ({
    id: "action" + index, requiredPermissions: []
  }));
  assert.ok(validatePluginManifest({ ...validManifest(), actions }).errors.some(
    (entry) => entry.code === "invalid_action_catalog"
  ));
});

test("rejects sparse permission and action arrays", () => {
  const permissions = new Array(1);
  const actions = new Array(1);
  assert.equal(validatePluginManifest({ ...validManifest(), permissions }).valid, false);
  assert.equal(validatePluginManifest({ ...validManifest(), actions }).valid, false);
  assert.equal(validatePluginManifest({
    ...validManifest(), actions: [{ id: "notify", requiredPermissions: new Array(1) }]
  }).valid, false);
});

test("rejects malformed and duplicate permission names", () => {
  const result = validatePluginManifest({
    ...validManifest(),
    permissions: ["memory.read", "memory.read", "../unsafe"]
  });
  assert.ok(result.errors.some((entry) => entry.code === "duplicate_permission"));
  assert.ok(result.errors.some((entry) => entry.code === "invalid_permission"));
});

test("enforces canonical identifier and version length limits", () => {
  const tooLongPluginId = "a".repeat(129) + ".example";
  const tooLongPermission = "a".repeat(129) + ".read";
  assert.ok(validatePluginManifest({ ...validManifest(), pluginId: tooLongPluginId }).errors.some(
    (entry) => entry.path === "pluginId"
  ));
  assert.ok(validatePluginManifest({ ...validManifest(), version: "1".repeat(129) + ".0.0" }).errors.some(
    (entry) => entry.path === "version"
  ));
  assert.ok(validatePluginManifest({ ...validManifest(), permissions: [tooLongPermission] }).errors.some(
    (entry) => entry.code === "invalid_permission"
  ));
  assert.ok(validatePluginManifest({
    ...validManifest(), actions: [{ id: "a".repeat(129), requiredPermissions: [] }]
  }).errors.some((entry) => entry.code === "invalid_action_id"));
});

test("validates optional display metadata and rejects oversized values", () => {
  assert.equal(validatePluginManifest({ ...validManifest(), name: "X".repeat(81) }).valid, false);
  assert.equal(validatePluginManifest({ ...validManifest(), description: "X".repeat(501) }).valid, false);
  assert.equal(validatePluginManifest({ ...validManifest(), name: "   " }).valid, false);
});

test("does not silently accept extra top-level fields", () => {
  const result = validatePluginManifest({ ...validManifest(), permissionsGranted: ["memory.read"] });
  assert.ok(result.errors.some((entry) => entry.code === "unknown_field"));
});
