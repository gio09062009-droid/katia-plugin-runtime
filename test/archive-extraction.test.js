import test from "node:test";
import assert from "node:assert/strict";
import { extractZipArchiveToMemory } from "../src/archive-extraction.js";
import { createZipFixture } from "./helpers/zip-fixture.js";

test("extracts stored and deflated files into memory", () => {
  const archive = createZipFixture([
    { name: "plugin.js", data: "module bytes" },
    { name: "assets/icon.txt", data: "image fixture", method: 8 },
    { name: "assets/", data: "" }
  ]);
  const result = extractZipArchiveToMemory(archive);
  assert.equal(result.valid, true);
  assert.equal(result.fileCount, 2);
  assert.equal(result.totalBytes, Buffer.byteLength("module bytesimage fixture"));
  assert.equal(result.files[0].path, "plugin.js");
  assert.equal(result.files[0].bytes.toString(), "module bytes");
  assert.equal(result.files[1].bytes.toString(), "image fixture");
});

test("extracts entries that use a ZIP data descriptor", () => {
  const archive = createZipFixture([{
    name: "descriptor.txt", data: "descriptor content", descriptor: true
  }]);
  const result = extractZipArchiveToMemory(archive);
  assert.equal(result.valid, true);
  assert.equal(result.files[0].bytes.toString(), "descriptor content");
});

test("rejects a corrupt deflate stream", () => {
  const archive = createZipFixture([{
    name: "broken.bin", data: "expected data", method: 8,
    compressedOverride: Buffer.from([0xff, 0xff])
  }]);
  const result = extractZipArchiveToMemory(archive);
  assert.equal(result.valid, false);
  assert.equal(result.reason, "entry_decompression_failed");
});

test("caps decompression output even when the archive declares a smaller size", () => {
  const payload = Buffer.alloc(4096);
  for (let i = 0; i < payload.length; i++) payload[i] = (i * 73 + 19) & 0xff;
  const archive = createZipFixture([{
    name: "oversized-output.bin", data: payload, method: 8,
    uncompressedSizeOverride: 1
  }]);
  const result = extractZipArchiveToMemory(archive);
  assert.equal(result.valid, false);
  assert.equal(result.reason, "entry_decompression_failed");
});

test("rejects payloads whose CRC differs from signed archive metadata", () => {
  const archive = createZipFixture([{
    name: "tampered.bin", data: "payload", crcOverride: 0x12345678
  }]);
  const result = extractZipArchiveToMemory(archive);
  assert.equal(result.valid, false);
  assert.equal(result.reason, "entry_crc_mismatch");
});

test("revalidates archive paths and resource limits before decompression", () => {
  const archive = createZipFixture([{ name: "../escape", data: "x" }]);
  const result = extractZipArchiveToMemory(archive);
  assert.equal(result.valid, false);
  assert.equal(result.reason, "archive_not_validated");
  assert.equal(result.inspectionReason, "unsafe_entry_path");
});

test("does not create files or execute extracted content", () => {
  const archive = createZipFixture([{ name: "plugin.js", data: "throw new Error('must not run')" }]);
  const result = extractZipArchiveToMemory(archive);
  assert.equal(result.valid, true);
  assert.equal(result.files[0].bytes.toString(), "throw new Error('must not run')");
});

test("rejects invalid stored-entry size metadata", () => {
  const archive = createZipFixture([{
    name: "bad-stored.bin", data: "abc", compressedOverride: Buffer.from("x")
  }]);
  const result = extractZipArchiveToMemory(archive);
  assert.equal(result.valid, false);
  assert.equal(result.inspectionReason, "stored_size_mismatch");
});
