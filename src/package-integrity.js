import { createHash, timingSafeEqual } from "node:crypto";

const DIGEST_PATTERN = /^sha256:[a-f0-9]{64}$/;

/**
 * Verify package bytes against a SHA-256 digest obtained from a trusted,
 * authenticated source (for example, a signed release manifest).
 *
 * This function does not establish that the expected digest is trustworthy.
 * It does not parse, execute, or sandbox the package.
 */
export function verifyPackageDigest(packageBytes, trustedDigest) {
  if (!(packageBytes instanceof Uint8Array)) {
    return { valid: false, reason: "invalid_package_bytes" };
  }

  if (
    typeof trustedDigest !== "string" ||
    !DIGEST_PATTERN.test(trustedDigest)
  ) {
    return { valid: false, reason: "invalid_trusted_digest" };
  }

  try {
    const actualDigest = createHash("sha256")
      .update(packageBytes)
      .digest("hex");

    const actual = Buffer.from(`sha256:${actualDigest}`, "ascii");
    const expected = Buffer.from(trustedDigest, "ascii");

    return timingSafeEqual(actual, expected)
      ? { valid: true, reason: "digest_match" }
      : { valid: false, reason: "digest_mismatch" };
  } catch {
    return { valid: false, reason: "digest_verification_failed" };
  }
}
