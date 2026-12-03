import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { verifySignedManifest } from "../src/signed-manifest.js";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const { publicKey: otherPublicKey } = generateKeyPairSync("ed25519");
const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
const otherPublicKeyPem = otherPublicKey.export({ type: "spki", format: "pem" });
const manifestBytes = new TextEncoder().encode(
  '{"schema":1,"pluginId":"example.plugin","version":"1.0.0"}'
);
const signatureBase64 = sign(null, manifestBytes, privateKey).toString("base64");

test("accepts an Ed25519 signature over the exact manifest bytes", () => {
  assert.deepEqual(
    verifySignedManifest({ manifestBytes, signatureBase64, publicKeyPem }),
    { valid: true, reason: "signature_valid" }
  );
});

test("rejects manifest bytes changed after signing", () => {
  const changed = new TextEncoder().encode(
    '{"schema":1,"pluginId":"other.plugin","version":"1.0.0"}'
  );
  assert.deepEqual(
    verifySignedManifest({ manifestBytes: changed, signatureBase64, publicKeyPem }),
    { valid: false, reason: "signature_invalid" }
  );
});

test("rejects a signature verified with a different public key", () => {
  assert.deepEqual(
    verifySignedManifest({ manifestBytes, signatureBase64, publicKeyPem: otherPublicKeyPem }),
    { valid: false, reason: "signature_invalid" }
  );
});

test("rejects malformed signature encodings", () => {
  for (const malformed of ["", "not-base64", "A".repeat(88), "A".repeat(87)]) {
    assert.equal(
      verifySignedManifest({ manifestBytes, signatureBase64: malformed, publicKeyPem }).reason,
      "invalid_signature_encoding"
    );
  }
});

test("rejects missing or malformed manifest bytes", () => {
  assert.equal(
    verifySignedManifest({ signatureBase64, publicKeyPem }).reason,
    "invalid_manifest_bytes"
  );
});

test("rejects missing trusted key and unsupported key type", () => {
  assert.equal(
    verifySignedManifest({ manifestBytes, signatureBase64 }).reason,
    "trusted_key_unavailable"
  );

  const { publicKey: rsaKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const rsaPem = rsaKey.export({ type: "spki", format: "pem" });
  assert.equal(
    verifySignedManifest({ manifestBytes, signatureBase64, publicKeyPem: rsaPem }).reason,
    "unsupported_signing_key"
  );
});
