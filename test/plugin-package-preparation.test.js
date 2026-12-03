import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { createTrustedKeyring } from "../src/trusted-keyring.js";
import { prepareVerifiedPluginPackage } from "../src/plugin-package-preparation.js";
import { createZipFixture } from "./helpers/zip-fixture.js";

const NOW = 1_800_000_000_000;
const KEY_ID = "katia-preparation-key";
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
const keyring = createTrustedKeyring({
  now: () => NOW,
  keys: [{
    keyId: KEY_ID, algorithm: "Ed25519", publicKeyPem, status: "active",
    purpose: "manifest-signing", notBefore: NOW - 1000, notAfter: NOW + 1000
  }]
});

function signedInput(entries, overrides = {}) {
  const packageBytes = createZipFixture(entries);
  const packageDigest = "sha256:" + createHash("sha256").update(packageBytes).digest("hex");
  const manifest = {
    schema: 1, pluginId: "com.katia.prepared", version: "1.0.0",
    packageDigest, permissions: ["katia.memory.read"], ...overrides
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest));
  return {
    manifestBytes, packageBytes, keyId: KEY_ID,
    signatureBase64: sign(null, manifestBytes, privateKey).toString("base64"),
    keyring
  };
}

test("prepares a signed plugin into bounded in-memory file buffers", () => {
  const result = prepareVerifiedPluginPackage(signedInput([
    { name: "plugin.js", data: "module content" },
    { name: "assets/icon.txt", data: "asset bytes", method: 8 }
  ]));
  assert.equal(result.valid, true);
  assert.equal(result.reason, "package_prepared_in_memory");
  assert.equal(result.fileCount, 2);
  assert.equal(result.files[0].bytes.toString(), "module content");
  assert.equal(result.files[1].bytes.toString(), "asset bytes");
  assert.equal(result.manifest.pluginId, "com.katia.prepared");
});

test("rejects invalid signature before preparing package files", () => {
  const input = signedInput([{ name: "plugin.js", data: "x" }]);
  input.signatureBase64 = Buffer.alloc(64).toString("base64");
  const result = prepareVerifiedPluginPackage(input);
  assert.equal(result.valid, false);
  assert.equal(result.reason, "package_verification_failed");
  assert.equal(result.verificationDetail, "signature_invalid");
});

test("rejects signed archives with unsafe paths", () => {
  const result = prepareVerifiedPluginPackage(signedInput([
    { name: "../outside.js", data: "x" }
  ]));
  assert.equal(result.reason, "package_verification_failed");
  assert.equal(result.verificationDetail, "unsafe_entry_path");
});

test("rejects corrupted compressed payloads after signature and metadata checks", () => {
  const result = prepareVerifiedPluginPackage(signedInput([{
    name: "broken.bin", data: "valid original payload", method: 8,
    compressedOverride: Buffer.from([0xff, 0xff])
  }]));
  assert.equal(result.reason, "package_extraction_failed");
  assert.equal(result.extractionReason, "entry_decompression_failed");
});

test("rejects CRC mismatches during actual decompression", () => {
  const result = prepareVerifiedPluginPackage(signedInput([{
    name: "bad-crc.bin", data: "payload", crcOverride: 0x12345678
  }]));
  assert.equal(result.reason, "package_extraction_failed");
  assert.equal(result.extractionReason, "entry_crc_mismatch");
});

test("does not mutate caller-owned manifest or package bytes", () => {
  const input = signedInput([{ name: "plugin.js", data: "module content" }]);
  const originalManifest = Buffer.from(input.manifestBytes);
  const originalPackage = Buffer.from(input.packageBytes);
  const result = prepareVerifiedPluginPackage(input);
  assert.equal(result.valid, true);
  assert.deepEqual(input.manifestBytes, originalManifest);
  assert.deepEqual(input.packageBytes, originalPackage);
});

test("rejects invalid resource limits", () => {
  const result = prepareVerifiedPluginPackage(
    signedInput([{ name: "plugin.js", data: "x" }]),
    { maxTotalUncompressedBytes: 0 }
  );
  assert.equal(result.reason, "package_verification_failed");
});
