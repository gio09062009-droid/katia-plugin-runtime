import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { createTrustedKeyring } from "../src/trusted-keyring.js";
import { verifyInstallablePluginPackage } from "../src/plugin-package-verification.js";
import { createZipFixture } from "./helpers/zip-fixture.js";

const NOW = 1_800_000_000_000;
const KEY_ID = "katia-archive-key";
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
const keyring = createTrustedKeyring({
  now: () => NOW,
  keys: [{
    keyId: KEY_ID, algorithm: "Ed25519", publicKeyPem, status: "active",
    purpose: "manifest-signing", notBefore: NOW - 1000, notAfter: NOW + 1000
  }]
});

function signedPackage(entries = [{ name: "plugin.js", data: "export default 1;" }], manifestOverrides = {}) {
  const packageBytes = createZipFixture(entries);
  const packageDigest = "sha256:" + createHash("sha256").update(packageBytes).digest("hex");
  const manifest = {
    schema: 1, pluginId: "com.katia.archive", version: "1.0.0",
    packageDigest, permissions: ["katia.memory.read"], ...manifestOverrides
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest));
  return {
    manifestBytes, packageBytes, keyId: KEY_ID,
    signatureBase64: sign(null, manifestBytes, privateKey).toString("base64"),
    keyring
  };
}

test("verifies signature, digest, and safe ZIP metadata together", () => {
  const result = verifyInstallablePluginPackage(signedPackage([
    { name: "plugin.js", data: "export default 1;" },
    { name: "assets/", data: "" },
    { name: "assets/icon.png", data: "fixture", method: 8 }
  ]));
  assert.equal(result.valid, true);
  assert.equal(result.reason, "package_and_archive_verified");
  assert.equal(result.archive.entryCount, 3);
  assert.equal(result.manifest.pluginId, "com.katia.archive");
});

test("rejects invalid signatures before archive acceptance", () => {
  const input = signedPackage();
  input.signatureBase64 = Buffer.alloc(64).toString("base64");
  const result = verifyInstallablePluginPackage(input);
  assert.equal(result.valid, false);
  assert.equal(result.reason, "package_not_verified");
  assert.equal(result.verificationReason, "signature_invalid");
});

test("rejects package bytes changed after signing", () => {
  const input = signedPackage();
  input.packageBytes = createZipFixture([{ name: "different.js", data: "x" }]);
  const result = verifyInstallablePluginPackage(input);
  assert.equal(result.reason, "package_not_verified");
  assert.equal(result.verificationReason, "digest_mismatch");
});

test("rejects a signed ZIP containing traversal paths", () => {
  const result = verifyInstallablePluginPackage(signedPackage([
    { name: "../outside.js", data: "no" }
  ]));
  assert.equal(result.reason, "archive_invalid");
  assert.equal(result.archiveReason, "unsafe_entry_path");
});

test("rejects a signed ZIP containing symlinks", () => {
  const result = verifyInstallablePluginPackage(signedPackage([
    { name: "shortcut", data: "target", platform: "unix", mode: 0xa1ff }
  ]));
  assert.equal(result.reason, "archive_invalid");
  assert.equal(result.archiveReason, "special_file_type_unsupported");
});

test("does not mutate caller-owned package bytes during verification", () => {
  const input = signedPackage();
  const originalReference = input.packageBytes;
  const originalBytes = Buffer.from(input.packageBytes);
  const result = verifyInstallablePluginPackage(input);
  assert.equal(result.valid, true);
  assert.equal(input.packageBytes, originalReference);
  assert.deepEqual(input.packageBytes, originalBytes);
  assert.equal(result.packageDigest, result.manifest.packageDigest);
});

test("fails closed on invalid archive limits", () => {
  const result = verifyInstallablePluginPackage(signedPackage(), { maxEntries: 0 });
  assert.equal(result.reason, "archive_invalid");
  assert.equal(result.archiveReason, "invalid_archive_limits");
});
