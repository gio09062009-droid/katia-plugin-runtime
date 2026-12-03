import test from "node:test";
import assert from "node:assert/strict";
import { deflateRawSync } from "node:zlib";
import { inspectZipArchive } from "../src/archive-inspector.js";

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function zip(entries, options = {}) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name, entry.encoding === "ascii" ? "ascii" : "utf8");
    const raw = Buffer.from(entry.data ?? "");
    const method = entry.method ?? 0;
    const compressed = method === 8 ? deflateRawSync(raw) : raw;
    const useDescriptor = entry.descriptor === true;
    const flags = entry.flags ?? (0x0800 | (useDescriptor ? 0x0008 : 0));
    const crc = crc32(raw);
    const directory = entry.name.endsWith("/");
    const madeBy = entry.platform === "unix" ? 0x031e : 0x001e;
    const mode = entry.mode ?? (directory ? 0x41ed : 0x81a4);
    const external = entry.external ?? (((mode << 16) >>> 0) | (directory ? 0x10 : 0));
    const local = Buffer.alloc(30 + name.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(flags, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(useDescriptor ? 0 : crc, 14);
    local.writeUInt32LE(useDescriptor ? 0 : compressed.length, 18);
    local.writeUInt32LE(useDescriptor ? 0 : raw.length, 22);
    local.writeUInt16LE(name.length, 26);
    name.copy(local, 30);
    compressed.copy(local, 30 + name.length);
    locals.push(local, compressed);
    let descriptorLength = 0;
    if (useDescriptor) {
      const descriptor = Buffer.alloc(16);
      descriptor.writeUInt32LE(0x08074b50, 0);
      descriptor.writeUInt32LE(crc, 4);
      descriptor.writeUInt32LE(compressed.length, 8);
      descriptor.writeUInt32LE(raw.length, 12);
      locals.push(descriptor);
      descriptorLength = descriptor.length;
    }

    const central = Buffer.alloc(46 + name.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(madeBy, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(flags, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(raw.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(external >>> 0, 38);
    central.writeUInt32LE(offset, 42);
    name.copy(central, 46);
    centrals.push(central);
    offset += local.length + compressed.length + descriptorLength;
  }
  const centralBytes = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBytes.length, 12);
  eocd.writeUInt32LE(offset, 16);
  let archive = Buffer.concat([...locals, centralBytes, eocd]);
  if (options.trailing) archive = Buffer.concat([archive, Buffer.from("trailing")]);
  return archive;
}

test("accepts safe stored and deflated file entries", () => {
  const result = inspectZipArchive(zip([
    { name: "plugin.json", data: '{"schema":1}' },
    { name: "assets/katia.png", data: "image-bytes", method: 8 }
  ]));
  assert.equal(result.valid, true);
  assert.equal(result.entryCount, 2);
  assert.equal(result.entries[1].path, "assets/katia.png");
});

test("accepts valid data descriptors and rejects descriptor tampering", () => {
  const valid = zip([{ name: "descriptor.txt", data: "descriptor payload", descriptor: true }]);
  assert.equal(inspectZipArchive(valid).valid, true);
  const tampered = Buffer.from(valid);
  const compressedLength = Buffer.from("descriptor payload").length;
  const descriptorOffset = 30 + Buffer.byteLength("descriptor.txt") + compressedLength;
  tampered.writeUInt32LE(0x12345678, descriptorOffset + 4);
  assert.equal(inspectZipArchive(tampered).reason, "data_descriptor_mismatch");
});

test("accepts explicit directories with children", () => {
  const result = inspectZipArchive(zip([
    { name: "assets/", data: "" },
    { name: "assets/icon.png", data: "image" }
  ]));
  assert.equal(result.valid, true);
});

test("rejects traversal, absolute, drive, and backslash paths", () => {
  for (const name of ["../escape.txt", "/absolute.txt", "C:/windows.txt", "folder\\escape.txt"]) {
    assert.equal(inspectZipArchive(zip([{ name, data: "x" }])).reason, "unsafe_entry_path", name);
  }
});

test("rejects duplicate paths and file-directory prefix conflicts", () => {
  assert.equal(inspectZipArchive(zip([
    { name: "Assets/a.txt", data: "x" }, { name: "assets/A.txt", data: "y" }
  ])).reason, "duplicate_entry_path");
  assert.equal(inspectZipArchive(zip([
    { name: "assets", data: "x" }, { name: "assets/icon.png", data: "y" }
  ])).reason, "file_directory_path_conflict");
});

test("rejects normalized Unicode collisions and Windows path hazards", () => {
  assert.equal(inspectZipArchive(zip([
    { name: "caf\u00e9.txt", data: "x" }, { name: "cafe\u0301.txt", data: "y" }
  ])).reason, "duplicate_entry_path");
  assert.equal(inspectZipArchive(zip([{ name: "folder./file.txt", data: "x" }])).reason,
    "unsafe_entry_path");
  assert.equal(inspectZipArchive(zip([{ name: "a".repeat(256) + ".txt", data: "x" }])).reason,
    "unsafe_entry_path");
});

test("rejects Unix symlinks and special file types", () => {
  assert.equal(inspectZipArchive(zip([
    { name: "link", data: "target", platform: "unix", mode: 0xa1ff }
  ])).reason, "special_file_type_unsupported");
});

test("rejects Windows reparse points", () => {
  assert.equal(inspectZipArchive(zip([
    { name: "junction", data: "target", external: 0x00000400 }
  ])).reason, "reparse_point_unsupported");
});

test("rejects encryption, unsupported compression, and malformed flags", () => {
  assert.equal(inspectZipArchive(zip([{ name: "a", data: "x", flags: 0x0801 }])).reason,
    "archive_feature_unsupported");
  assert.equal(inspectZipArchive(zip([{ name: "a", data: "x", method: 12 }])).reason,
    "compression_method_unsupported");
});

test("enforces entry count, per-file size, total size, and compression ratio", () => {
  const archive = zip([{ name: "a.txt", data: "1234567890" }]);
  assert.equal(inspectZipArchive(archive, { maxEntries: 1, maxFileBytes: 5 }).reason,
    "file_size_out_of_bounds");
  assert.equal(inspectZipArchive(archive, { maxTotalUncompressedBytes: 5 }).reason,
    "total_uncompressed_size_out_of_bounds");
  assert.equal(inspectZipArchive(zip([{ name: "bomb.txt", data: "A".repeat(4096), method: 8 }]),
    { maxCompressionRatio: 2 }).reason, "compression_ratio_out_of_bounds");
  assert.equal(inspectZipArchive(zip([{ name: "a" }, { name: "b" }]), { maxEntries: 1 }).reason,
    "entry_count_out_of_bounds");
});

test("rejects malformed, truncated, and trailing archive data", () => {
  const good = zip([{ name: "a.txt", data: "x" }]);
  assert.equal(inspectZipArchive(Buffer.from("not a zip")).reason, "archive_size_out_of_bounds");
  assert.equal(inspectZipArchive(good.subarray(0, good.length - 5)).valid, false);
  assert.equal(inspectZipArchive(zip([{ name: "a.txt", data: "x" }], { trailing: true })).reason,
    "end_record_missing");
});

test("rejects non-UTF8 names and unsupported ZIP64 markers", () => {
  const invalidName = zip([{ name: "safe.txt", data: "x" }]);
  const centralOffset = invalidName.readUInt32LE(invalidName.length - 22 + 16);
  invalidName[30] = 0xff;
  invalidName[centralOffset + 46] = 0xff;
  assert.equal(inspectZipArchive(invalidName).reason, "entry_name_encoding_invalid");
  const zip64 = zip([{ name: "a", data: "x" }]);
  const eocd = zip64.length - 22;
  zip64.writeUInt16LE(0xffff, eocd + 8);
  zip64.writeUInt16LE(0xffff, eocd + 10);
  assert.equal(inspectZipArchive(zip64).reason, "zip64_unsupported");
});

test("rejects a local header that disagrees with the central directory", () => {
  const archive = zip([{ name: "safe.txt", data: "x" }]);
  archive.writeUInt16LE(8, 8);
  assert.equal(inspectZipArchive(archive).reason, "local_header_mismatch");
});

test("rejects invalid limit configuration and empty archives", () => {
  assert.equal(inspectZipArchive(zip([{ name: "a", data: "x" }]), { maxEntries: 0 }).reason,
    "invalid_archive_limits");
  assert.equal(inspectZipArchive(zip([])).reason, "entry_count_out_of_bounds");
});
