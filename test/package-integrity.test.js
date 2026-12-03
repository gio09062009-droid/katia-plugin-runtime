import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { verifyPackageDigest } from "../src/package-integrity.js";

const bytes = (value) => new TextEncoder().encode(value);
const digestOf = (value) =>
  `sha256:${createHash("sha256").update(bytes(value)).digest("hex")}`;

test("accepts bytes matching the trusted SHA-256 digest", () => {
  const payload = bytes("katia-plugin-fixture-v1");
  assert.deepEqual(
    verifyPackageDigest(payload, digestOf("katia-plugin-fixture-v1")),
    { valid: true, reason: "digest_match" }
  );
});

test("rejects package bytes changed after the trusted digest was recorded", () => {
  const trustedDigest = digestOf("katia-plugin-fixture-v1");
  assert.deepEqual(
    verifyPackageDigest(bytes("katia-plugin-fixture-tampered"), trustedDigest),
    { valid: false, reason: "digest_mismatch" }
  );
});

test("rejects non-byte package inputs", () => {
  assert.equal(
    verifyPackageDigest("not bytes", digestOf("fixture")).reason,
    "invalid_package_bytes"
  );
  assert.equal(
    verifyPackageDigest(null, digestOf("fixture")).reason,
    "invalid_package_bytes"
  );
});

test("rejects malformed or non-canonical digest strings", () => {
  for (const digest of [
    "",
    "sha256:ABCDEF",
    "sha1:" + "a".repeat(40),
    "sha256:" + "A".repeat(64),
    "sha256:" + "g".repeat(64),
    "sha256:" + "a".repeat(63)
  ]) {
    assert.equal(
      verifyPackageDigest(bytes("fixture"), digest).reason,
      "invalid_trusted_digest"
    );
  }
});

test("rejects missing trusted digest", () => {
  assert.equal(
    verifyPackageDigest(bytes("fixture"), undefined).reason,
    "invalid_trusted_digest"
  );
});
