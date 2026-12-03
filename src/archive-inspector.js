const DEFAULT_LIMITS = Object.freeze({
  maxArchiveBytes: 25 * 1024 * 1024,
  maxEntries: 500,
  maxFileBytes: 5 * 1024 * 1024,
  maxTotalUncompressedBytes: 50 * 1024 * 1024,
  maxCompressionRatio: 100,
  maxPathBytes: 1024,
  maxPathSegmentBytes: 255,
  maxPathDepth: 16
});
const decoder = new TextDecoder("utf-8", { fatal: true });
const deny = (reason) => ({ valid: false, reason });
const has = (value, mask) => (value & mask) !== 0;

function decodeName(bytes, utf8) {
  try {
    if (utf8) return decoder.decode(bytes);
    if (bytes.some((byte) => byte > 0x7f)) return null;
    return String.fromCharCode(...bytes);
  } catch {
    return null;
  }
}

function validatePath(name, isDirectory, maxPathBytes, maxPathSegmentBytes, maxPathDepth) {
  if (typeof name !== "string" || name.length === 0 || name.includes("\0") ||
      name.includes("\\") || name.startsWith("/") || /^[a-zA-Z]:/.test(name) ||
      new TextEncoder().encode(name).byteLength > maxPathBytes) return null;

  const path = isDirectory ? name.slice(0, -1) : name;
  if (!path || path.endsWith("/")) return null;
  const parts = path.split("/");
  if (parts.length > maxPathDepth || parts.some((part) =>
    !part || part === "." || part === ".." || part.includes(":") || part.endsWith(".") || part.endsWith(" ") ||
    new TextEncoder().encode(part).byteLength > maxPathSegmentBytes ||
    /[\u0000-\u001f\u007f]/.test(part) ||
    /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part)
  )) return null;
  return { path, parts };
}

function validateExtraFields(bytes) {
  let offset = 0;
  while (offset < bytes.length) {
    if (offset + 4 > bytes.length) return false;
    const id = bytes.readUInt16LE(offset);
    const length = bytes.readUInt16LE(offset + 2);
    offset += 4;
    if (offset + length > bytes.length || id === 0x0001 || id === 0x7075) return false;
    offset += length;
  }
  return offset === bytes.length;
}

function findEndRecord(buffer) {
  const minimum = Math.max(0, buffer.length - 22 - 0xffff);
  for (let offset = buffer.length - 22; offset >= minimum; offset--) {
    if (buffer.readUInt32LE(offset) !== 0x06054b50) continue;
    const commentLength = buffer.readUInt16LE(offset + 20);
    if (offset + 22 + commentLength === buffer.length) return offset;
  }
  return -1;
}

/**
 * Inspect ZIP metadata without extracting or decompressing content.
 * The returned entry list is advisory input for a separately reviewed
 * extraction implementation; it is not proof that file payloads are safe.
 */
export function inspectZipArchive(input, suppliedLimits = {}) {
  if (!(input instanceof Uint8Array)) return deny("invalid_archive_bytes");
  const buffer = Buffer.from(input);
  const limits = { ...DEFAULT_LIMITS, ...suppliedLimits };
  if (Object.values(limits).some((value) => !Number.isSafeInteger(value) || value <= 0)) {
    return deny("invalid_archive_limits");
  }
  if (buffer.length < 22 || buffer.length > limits.maxArchiveBytes) return deny("archive_size_out_of_bounds");

  const eocd = findEndRecord(buffer);
  if (eocd < 0) return deny("end_record_missing");
  const disk = buffer.readUInt16LE(eocd + 4);
  const centralDisk = buffer.readUInt16LE(eocd + 6);
  const diskEntries = buffer.readUInt16LE(eocd + 8);
  const totalEntries = buffer.readUInt16LE(eocd + 10);
  const centralSize = buffer.readUInt32LE(eocd + 12);
  const centralOffset = buffer.readUInt32LE(eocd + 16);

  if (disk !== 0 || centralDisk !== 0 || diskEntries !== totalEntries) return deny("multi_disk_archive_unsupported");
  if (totalEntries === 0xffff || centralSize === 0xffffffff || centralOffset === 0xffffffff) return deny("zip64_unsupported");
  if (totalEntries === 0 || totalEntries > limits.maxEntries) return deny("entry_count_out_of_bounds");
  if (centralOffset + centralSize !== eocd || centralOffset > buffer.length) return deny("central_directory_bounds_invalid");

  const entries = [];
  const ranges = [];
  const seen = new Map();
  let cursor = centralOffset;
  let totalUncompressed = 0;

  for (let index = 0; index < totalEntries; index++) {
    if (cursor + 46 > eocd || buffer.readUInt32LE(cursor) !== 0x02014b50) return deny("central_entry_invalid");
    const madeBy = buffer.readUInt16LE(cursor + 4);
    const flags = buffer.readUInt16LE(cursor + 8);
    const method = buffer.readUInt16LE(cursor + 10);
    const crc32 = buffer.readUInt32LE(cursor + 16);
    const compressedSize = buffer.readUInt32LE(cursor + 20);
    const uncompressedSize = buffer.readUInt32LE(cursor + 24);
    const nameLength = buffer.readUInt16LE(cursor + 28);
    const extraLength = buffer.readUInt16LE(cursor + 30);
    const commentLength = buffer.readUInt16LE(cursor + 32);
    const diskStart = buffer.readUInt16LE(cursor + 34);
    const externalAttributes = buffer.readUInt32LE(cursor + 38);
    const localOffset = buffer.readUInt32LE(cursor + 42);
    const end = cursor + 46 + nameLength + extraLength + commentLength;

    if (end > eocd || nameLength === 0 || diskStart !== 0) return deny("central_entry_bounds_invalid");
    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localOffset === 0xffffffff) return deny("zip64_unsupported");
    if ((flags & ~0x080e) !== 0 || has(flags, 0x0001) || has(flags, 0x0040) || has(flags, 0x2000)) return deny("archive_feature_unsupported");
    if (method !== 0 && method !== 8) return deny("compression_method_unsupported");
    if (method === 0 && compressedSize !== uncompressedSize) return deny("stored_size_mismatch");
    if (method === 0 && has(flags, 0x0006)) return deny("stored_compression_flags_invalid");

    const nameBytes = buffer.subarray(cursor + 46, cursor + 46 + nameLength);
    const extraBytes = buffer.subarray(cursor + 46 + nameLength, cursor + 46 + nameLength + extraLength);
    if (!validateExtraFields(extraBytes)) return deny("extra_field_unsupported_or_invalid");
    const name = decodeName(nameBytes, has(flags, 0x0800));
    if (!name) return deny("entry_name_encoding_invalid");

    const unixPlatform = [3, 19].includes(madeBy >>> 8);
    const dosAttributes = externalAttributes & 0xffff;
    if (has(dosAttributes, 0x0400)) return deny("reparse_point_unsupported");
    const unixMode = externalAttributes >>> 16;
    const modeType = unixPlatform ? (unixMode & 0xf000) : 0;
    if (unixPlatform && (unixMode & 0o6000) !== 0) return deny("privileged_file_mode_unsupported");
    if (modeType !== 0 && modeType !== 0x8000 && modeType !== 0x4000) return deny("special_file_type_unsupported");

    const dosDirectory = has(dosAttributes, 0x0010);
    const isDirectory = name.endsWith("/") || modeType === 0x4000 || dosDirectory;
    if (isDirectory !== name.endsWith("/")) return deny("directory_name_mismatch");
    const checked = validatePath(name, isDirectory, limits.maxPathBytes, limits.maxPathSegmentBytes, limits.maxPathDepth);
    if (!checked) return deny("unsafe_entry_path");

    const canonical = checked.path.normalize("NFC").toLowerCase();
    if (seen.has(canonical)) return deny("duplicate_entry_path");
    seen.set(canonical, isDirectory);

    if (uncompressedSize > limits.maxFileBytes && !isDirectory) return deny("file_size_out_of_bounds");
    if (isDirectory && (compressedSize !== 0 || uncompressedSize !== 0)) return deny("directory_payload_invalid");
    if (compressedSize === 0 && uncompressedSize !== 0) return deny("compression_ratio_out_of_bounds");
    if (compressedSize > 0 && uncompressedSize / compressedSize > limits.maxCompressionRatio) {
      return deny("compression_ratio_out_of_bounds");
    }
    totalUncompressed += uncompressedSize;
    if (!Number.isSafeInteger(totalUncompressed) || totalUncompressed > limits.maxTotalUncompressedBytes) {
      return deny("total_uncompressed_size_out_of_bounds");
    }

    if (localOffset + 30 > centralOffset || buffer.readUInt32LE(localOffset) !== 0x04034b50) {
      return deny("local_header_invalid");
    }
    const localFlags = buffer.readUInt16LE(localOffset + 6);
    const localMethod = buffer.readUInt16LE(localOffset + 8);
    const localCrc = buffer.readUInt32LE(localOffset + 14);
    const localCompressed = buffer.readUInt32LE(localOffset + 18);
    const localUncompressed = buffer.readUInt32LE(localOffset + 22);
    const localNameLength = buffer.readUInt16LE(localOffset + 26);
    const localExtraLength = buffer.readUInt16LE(localOffset + 28);
    const localNameStart = localOffset + 30;
    const dataStart = localNameStart + localNameLength + localExtraLength;
    const dataEnd = dataStart + compressedSize;
    if (dataStart > centralOffset || dataEnd > centralOffset || localMethod !== method || localFlags !== flags) {
      return deny("local_header_mismatch");
    }
    if (localNameLength !== nameLength ||
        !buffer.subarray(localNameStart, localNameStart + localNameLength).equals(nameBytes) ||
        !validateExtraFields(buffer.subarray(localNameStart + localNameLength, dataStart))) {
      return deny("local_header_mismatch");
    }
    if (!has(flags, 0x0008) &&
        (localCrc !== crc32 || localCompressed !== compressedSize || localUncompressed !== uncompressedSize)) {
      return deny("local_header_mismatch");
    }
    if (has(flags, 0x0008) &&
        ![0, crc32].includes(localCrc) ||
        has(flags, 0x0008) && ![0, compressedSize].includes(localCompressed) ||
        has(flags, 0x0008) && ![0, uncompressedSize].includes(localUncompressed)) {
      return deny("local_header_mismatch");
    }

    let rangeEnd = dataEnd;
    if (has(flags, 0x0008)) {
      let descriptor = dataEnd;
      if (descriptor + 4 <= centralOffset && buffer.readUInt32LE(descriptor) === 0x08074b50) descriptor += 4;
      if (descriptor + 12 > centralOffset) return deny("data_descriptor_invalid");
      if (buffer.readUInt32LE(descriptor) !== crc32 ||
          buffer.readUInt32LE(descriptor + 4) !== compressedSize ||
          buffer.readUInt32LE(descriptor + 8) !== uncompressedSize) return deny("data_descriptor_mismatch");
      rangeEnd = descriptor + 12;
    }
    ranges.push([localOffset, rangeEnd]);
    entries.push({
      path: checked.path,
      kind: isDirectory ? "directory" : "file",
      compressionMethod: method,
      dataOffset: dataStart,
      compressedSize,
      uncompressedSize,
      crc32
    });
    cursor = end;
  }

  if (cursor !== eocd) return deny("central_directory_size_mismatch");
  ranges.sort((a, b) => a[0] - b[0]);
  for (let i = 1; i < ranges.length; i++) {
    if (ranges[i][0] < ranges[i - 1][1]) return deny("local_entries_overlap");
  }

  for (const [path, isDirectory] of seen) {
    const parts = path.split("/");
    for (let i = 1; i < parts.length; i++) {
      const parent = parts.slice(0, i).join("/");
      if (seen.has(parent) && seen.get(parent) === false) return deny("file_directory_path_conflict");
    }
  }

  return {
    valid: true,
    reason: "archive_metadata_valid",
    entryCount: entries.length,
    totalUncompressedBytes: totalUncompressed,
    entries
  };
}
