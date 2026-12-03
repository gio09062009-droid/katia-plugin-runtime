import { verifyInstallablePluginPackage } from "./plugin-package-verification.js";
import { extractZipArchiveToMemory } from "./archive-extraction.js";

/**
 * Prepare a signed plugin package for a future isolated installer:
 * verify its signature/digest and ZIP metadata, then decompress to bounded
 * memory buffers. No filesystem writes, module loading, or execution.
 */
export function prepareVerifiedPluginPackage(input, limits = {}) {
  try {
    if (!input || typeof input !== "object" ||
        !(input.manifestBytes instanceof Uint8Array) ||
        !(input.packageBytes instanceof Uint8Array)) {
      return { valid: false, reason: "invalid_package_input" };
    }

    const snapshot = {
      ...input,
      manifestBytes: Buffer.from(input.manifestBytes),
      packageBytes: Buffer.from(input.packageBytes)
    };
    const verified = verifyInstallablePluginPackage(snapshot, limits);
    if (!verified.valid) {
      return {
        valid: false,
        reason: "package_verification_failed",
        verificationReason: verified.reason,
        verificationDetail: verified.verificationReason ?? verified.archiveReason
      };
    }

    const extracted = extractZipArchiveToMemory(snapshot.packageBytes, limits);
    if (!extracted.valid) {
      return {
        valid: false,
        reason: "package_extraction_failed",
        extractionReason: extracted.reason,
        extractionDetail: extracted.inspectionReason
      };
    }

    return {
      valid: true,
      reason: "package_prepared_in_memory",
      manifest: verified.manifest,
      packageDigest: verified.packageDigest,
      archive: verified.archive,
      files: extracted.files,
      fileCount: extracted.fileCount,
      totalBytes: extracted.totalBytes
    };
  } catch {
    return { valid: false, reason: "package_preparation_unavailable" };
  }
}
