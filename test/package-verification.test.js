import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { createTrustedKeyring } from "../src/trusted-keyring.js";
import { verifyPluginPackage } from "../src/package-verification.js";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
const packageBytes = Buffer.from("isolated plugin package fixture");
const keyId = "katia-test-key-01";
const now = 1_800_000_000_000;

function createKeyring() {
  return createTrustedKeyring({
    now: () => now,
    keys: [{
      keyId, algorithm: "Ed25519", publicKeyPem, status: "active",
      purpose: "manifest-signing", notBefore: now - 1000, notAfter: now + 1000
    }]
  });
}

function signedInput(overrides = {}, bytes = packageBytes) {
  const packageDigest = "sha256:" + createHash("sha256").update(bytes).digest("hex");
  const manifest = {
    schema: 1,
    pluginId: "com.katia.sample",
    version: "1.0.0",
    packageDigest,
    permissions: ["memory.read"],
    ...overrides
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest));
  return {
    manifestBytes,
    signatureBase64: sign(null, manifestBytes, privateKey).toString("base64"),
    keyId,
    packageBytes: bytes,
    keyring: createKeyring()
  };
}

test("verifies signature, schema, and package digest in order", () => {
  const result = verifyPluginPackage(signedInput());
  assert.equal(result.valid, true);
  assert.equal(result.reason, "package_verified");
  assert.equal(result.manifest.pluginId, "com.katia.sample");
});

test("rejects modified manifest bytes before parsing", () => {
  const input = signedInput();
  input.manifestBytes[0] ^= 1;
  assert.equal(verifyPluginPackage(input).reason, "signature_invalid");
});

test("rejects malformed JSON even when those exact bytes are signed", () => {
  const manifestBytes = Buffer.from("{not-json");
  const input = {
    manifestBytes,
    signatureBase64: sign(null, manifestBytes, privateKey).toString("base64"),
    keyId, packageBytes, keyring: createKeyring()
  };
  assert.equal(verifyPluginPackage(input).reason, "manifest_parse_failed");
});

test("rejects a signed manifest that fails schema validation", () => {
  const result = verifyPluginPackage(signedInput({ pluginId: "../bad" }));
  assert.equal(result.reason, "manifest_invalid");
  assert.ok(result.errors.some((entry) => entry.path === "pluginId"));
});

test("rejects package bytes that do not match the signed digest", () => {
  const input = signedInput();
  input.packageBytes = Buffer.from("different package");
  assert.equal(verifyPluginPackage(input).reason, "digest_mismatch");
});

test("fails closed when trusted keyring is absent", () => {
  const input = signedInput();
  input.keyring = null;
  assert.equal(verifyPluginPackage(input).reason, "trusted_keyring_unavailable");
});

test("rejects missing, empty, and oversized byte inputs", () => {
  assert.equal(verifyPluginPackage({}).reason, "invalid_manifest_bytes");
  const input = signedInput();
  input.manifestBytes = Buffer.alloc(0);
  assert.equal(verifyPluginPackage(input).reason, "manifest_size_out_of_bounds");
  input.manifestBytes = Buffer.alloc(64 * 1024 + 1);
  assert.equal(verifyPluginPackage(input).reason, "manifest_size_out_of_bounds");
  input.manifestBytes = Buffer.from("signed");
  input.packageBytes = Buffer.alloc(25 * 1024 * 1024 + 1);
  assert.equal(verifyPluginPackage(input).reason, "package_size_out_of_bounds");
});

test("rejects invalid UTF-8 after signature verification", () => {
  const manifestBytes = Buffer.from([0xff, 0xfe, 0xfd]);
  const input = {
    manifestBytes,
    signatureBase64: sign(null, manifestBytes, privateKey).toString("base64"),
    keyId, packageBytes, keyring: createKeyring()
  };
  assert.equal(verifyPluginPackage(input).reason, "manifest_parse_failed");
});
