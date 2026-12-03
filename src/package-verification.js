import { TextDecoder } from "node:util";
import { verifyPackageDigest } from "./package-integrity.js";
import { validatePluginManifest } from "./manifest-validator.js";

const MAX_MANIFEST_BYTES = 64 * 1024;
const MAX_PACKAGE_BYTES = 25 * 1024 * 1024;
const utf8 = new TextDecoder("utf-8", { fatal: true });

function denied(reason) {
  return { valid: false, reason };
}

/**
 * Verify a downloaded plugin package without installing or executing it.
 * Signature verification happens before parsing; the exact signed bytes are
 * parsed, then schema-validated, then used to verify package bytes.
 */
export function verifyPluginPackage({
  manifestBytes,
  signatureBase64,
  keyId,
  packageBytes,
  keyring
} = {}) {
  if (!(manifestBytes instanceof Uint8Array)) return denied("invalid_manifest_bytes");
  if (!(packageBytes instanceof Uint8Array)) return denied("invalid_package_bytes");
  if (manifestBytes.byteLength === 0 || manifestBytes.byteLength > MAX_MANIFEST_BYTES) {
    return denied("manifest_size_out_of_bounds");
  }
  if (packageBytes.byteLength === 0 || packageBytes.byteLength > MAX_PACKAGE_BYTES) {
    return denied("package_size_out_of_bounds");
  }
  if (!keyring || typeof keyring.verify !== "function") {
    return denied("trusted_keyring_unavailable");
  }

  // Snapshot mutable buffers: verify and parse the exact same signed bytes.
  const signedBytes = Buffer.from(manifestBytes);
  const packageSnapshot = Buffer.from(packageBytes);

  let signatureResult;
  try {
    signatureResult = keyring.verify({ keyId, manifestBytes: signedBytes, signatureBase64 });
  } catch {
    return denied("signature_verification_failed");
  }
  if (!signatureResult || signatureResult.valid !== true) {
    return denied(
      typeof signatureResult?.reason === "string"
        ? signatureResult.reason
        : "signature_verification_failed"
    );
  }

  let manifest;
  try {
    manifest = JSON.parse(utf8.decode(signedBytes));
  } catch {
    return denied("manifest_parse_failed");
  }

  const validation = validatePluginManifest(manifest);
  if (!validation.valid) {
    return { valid: false, reason: "manifest_invalid", errors: validation.errors };
  }

  const integrity = verifyPackageDigest(packageSnapshot, manifest.packageDigest);
  if (!integrity.valid) return denied(integrity.reason);

  return {
    valid: true,
    reason: "package_verified",
    manifest,
    packageDigest: manifest.packageDigest
  };
}
