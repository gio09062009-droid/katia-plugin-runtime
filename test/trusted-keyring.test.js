import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { createTrustedKeyring } from "../src/trusted-keyring.js";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
const manifestBytes = new TextEncoder().encode('{"schema":1,"pluginId":"example.plugin"}');
const signatureBase64 = sign(null, manifestBytes, privateKey).toString("base64");
const NOW = 1_800_000_000_000;

function record(overrides = {}) {
  return {
    keyId: "katia-release-2026",
    algorithm: "Ed25519",
    purpose: "manifest-signing",
    publicKeyPem,
    status: "active",
    notBefore: NOW - 10_000,
    notAfter: NOW + 10_000,
    ...overrides
  };
}

function build(keys = [record()], now = () => NOW) {
  return createTrustedKeyring({ keys, now });
}

test("verifies a manifest using an active pinned key inside its validity window", () => {
  assert.deepEqual(
    build().verify({ keyId: "katia-release-2026", manifestBytes, signatureBase64 }),
    { valid: true, reason: "signature_valid" }
  );
});

test("rejects unknown, malformed, and revoked key IDs", () => {
  const keyring = build([record(), record({ keyId: "katia-revoked-2026", status: "revoked" })]);
  assert.equal(keyring.verify({ keyId: "missing-key", manifestBytes, signatureBase64 }).reason, "unknown_key");
  assert.equal(keyring.verify({ keyId: "../unsafe", manifestBytes, signatureBase64 }).reason, "invalid_key_id");
  assert.equal(keyring.verify({ keyId: "katia-revoked-2026", manifestBytes, signatureBase64 }).reason, "key_revoked");
});

test("rejects keys before activation and at or after expiration", () => {
  const before = build([record({ notBefore: NOW + 1 })]);
  const expired = build([record({ notAfter: NOW })]);
  assert.equal(before.verify({ keyId: "katia-release-2026", manifestBytes, signatureBase64 }).reason, "key_not_yet_valid");
  assert.equal(expired.verify({ keyId: "katia-release-2026", manifestBytes, signatureBase64 }).reason, "key_expired");
});

test("rejects an unavailable or invalid trusted clock", () => {
  const throwing = build([record()], () => { throw new Error("clock detail"); });
  const invalid = build([record()], () => Number.NaN);
  assert.equal(throwing.verify({ keyId: "katia-release-2026", manifestBytes, signatureBase64 }).reason, "trusted_time_unavailable");
  assert.equal(invalid.verify({ keyId: "katia-release-2026", manifestBytes, signatureBase64 }).reason, "trusted_time_unavailable");
});

test("fails construction for duplicate IDs or invalid trust records", () => {
  assert.throws(() => build([record(), record()]), /Duplicate/);
  assert.throws(() => build([record({ purpose: "package-encryption" })]), /policy/);
  assert.throws(() => build([record({ algorithm: "RSA" })]), /policy/);
  assert.throws(() => build([record({ notBefore: NOW, notAfter: NOW })]), /validity/);
  assert.throws(() => build([record({ publicKeyPem: "not a key" })]));
});

test("requires explicit registry configuration", () => {
  assert.throws(() => createTrustedKeyring(), /configuration/);
  assert.throws(() => createTrustedKeyring({ keys: "not-an-array" }), /configuration/);
});

test("does not accept a signature for altered manifest bytes", () => {
  const altered = new TextEncoder().encode('{"schema":1,"pluginId":"tampered.plugin"}');
  assert.equal(
    build().verify({ keyId: "katia-release-2026", manifestBytes: altered, signatureBase64 }).reason,
    "signature_invalid"
  );
});
