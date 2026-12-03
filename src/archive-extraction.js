import { inflateRawSync } from "node:zlib";
import { inspectZipArchive } from "./archive-inspector.js";

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Decompress validated ZIP entries into bounded memory buffers only.
 * This function does not write to disk, load modules, or execute plugin code.
 */
export function extractZipArchiveToMemory(input, limits = {}) {
  if (!(input instanceof Uint8Array)) return { valid: false, reason: "invalid_archive_bytes" };
  try {
    const snapshot = Buffer.from(input);
    const inspected = inspectZipArchive(snapshot, limits);
    if (!inspected.valid) {
      return { valid: false, reason: "archive_not_validated", inspectionReason: inspected.reason };
    }

    const files = [];
    let actualTotal = 0;
    for (const entry of inspected.entries) {
      if (entry.kind === "directory") continue;
      const compressed = snapshot.subarray(entry.dataOffset, entry.dataOffset + entry.compressedSize);
      let bytes;
      try {
        bytes = entry.compressionMethod === 0
          ? Buffer.from(compressed)
          : inflateRawSync(compressed, { maxOutputLength: Math.max(1, entry.uncompressedSize + 1) });
      } catch {
        return { valid: false, reason: "entry_decompression_failed", path: entry.path };
      }

      if (bytes.byteLength !== entry.uncompressedSize) {
        return { valid: false, reason: "entry_size_mismatch", path: entry.path };
      }
      if (crc32(bytes) !== entry.crc32) {
        return { valid: false, reason: "entry_crc_mismatch", path: entry.path };
      }
      actualTotal += bytes.byteLength;
      if (!Number.isSafeInteger(actualTotal) || actualTotal > inspected.totalUncompressedBytes) {
        return { valid: false, reason: "actual_total_size_mismatch" };
      }
      files.push({ path: entry.path, bytes });
    }

    if (actualTotal !== inspected.totalUncompressedBytes) {
      return { valid: false, reason: "actual_total_size_mismatch" };
    }
    return {
      valid: true,
      reason: "archive_extracted_to_memory",
      fileCount: files.length,
      totalBytes: actualTotal,
      files
    };
  } catch {
    return { valid: false, reason: "archive_extraction_unavailable" };
  }
}
