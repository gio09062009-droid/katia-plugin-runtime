import { verifyPluginPackage } from "./package-verification.js";
import { inspectZipArchive } from "./archive-inspector.js";

/**
 * Verify the signed manifest and package digest, then inspect ZIP metadata
 * on the exact same immutable byte snapshots. No extraction or execution.
 */
export function verifyInstallablePluginPackage(input, archiveLimits = {}) {
  try {
    if (!input || typeof input !== "object") {
      return { valid: false, reason: "invalid_package_input" };
    }
    if (!(input.manifestBytes instanceof Uint8Array) ||
        !(input.packageBytes instanceof Uint8Array)) {
      return { valid: false, reason: "invalid_package_input" };
    }
    const snapshot = {
      ...input,
      manifestBytes: Buffer.from(input.manifestBytes),
      packageBytes: Buffer.from(input.packageBytes)
    };
    const verified = verifyPluginPackage(snapshot);
    if (!verified.valid) {
      return {
        valid: false,
        reason: "package_not_verified",
        verificationReason: verified.reason
      };
    }

    const archive = inspectZipArchive(snapshot.packageBytes, archiveLimits);
    if (!archive.valid) {
      return {
        valid: false,
        reason: "archive_invalid",
        archiveReason: archive.reason
      };
    }

    return {
      valid: true,
      reason: "package_and_archive_verified",
      manifest: verified.manifest,
      packageDigest: verified.packageDigest,
      archive: {
        entryCount: archive.entryCount,
        totalUncompressedBytes: archive.totalUncompressedBytes,
        entries: archive.entries
      }
    };
  } catch {
    return { valid: false, reason: "package_verification_unavailable" };
  }
}
