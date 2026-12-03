import test from "node:test";
import assert from "node:assert/strict";
import { inspectZipArchive } from "../src/archive-inspector.js";
import { createZipFixture as zip } from "./helpers/zip-fixture.js";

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

test("rejects privileged Unix mode bits", () => {
  assert.equal(inspectZipArchive(zip([
    { name: "setuid.bin", data: "x", platform: "unix", mode: 0x89ed }
  ])).reason, "privileged_file_mode_unsupported");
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
