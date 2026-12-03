import { deflateRawSync } from "node:zlib";

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function createZipFixture(entries, options = {}) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name, entry.encoding === "ascii" ? "ascii" : "utf8");
    const raw = Buffer.from(entry.data ?? "");
    const method = entry.method ?? 0;
    const compressed = entry.compressedOverride ? Buffer.from(entry.compressedOverride) :
      (method === 8 ? deflateRawSync(raw) : raw);
    const useDescriptor = entry.descriptor === true;
    const flags = entry.flags ?? (0x0800 | (useDescriptor ? 0x0008 : 0));
    const crc = entry.crcOverride ?? crc32(raw);
    const declaredUncompressed = entry.uncompressedSizeOverride ?? raw.length;
    const directory = entry.name.endsWith("/");
    const madeBy = entry.platform === "unix" || entry.platform === "mac" ? 0x031e : 0x001e;
    const mode = entry.mode ?? (directory ? 0x41ed : 0x81a4);
    const external = entry.external ?? (((mode << 16) >>> 0) | (directory ? 0x10 : 0));
    const local = Buffer.alloc(30 + name.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(flags, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(useDescriptor ? 0 : crc, 14);
    local.writeUInt32LE(useDescriptor ? 0 : compressed.length, 18);
    local.writeUInt32LE(useDescriptor ? 0 : declaredUncompressed, 22);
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
      descriptor.writeUInt32LE(declaredUncompressed, 12);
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
    central.writeUInt32LE(declaredUncompressed, 24);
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
