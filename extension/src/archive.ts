// Just enough tar.gz and zip reading to take the podide binary out of a
// release archive. The archive's checksum is verified before this runs.

import { gunzipSync, inflateRawSync } from "node:zlib";

const maxFileSize = 256 << 20;

function baseName(path: string): string {
  return path.replace(/^\.\//, "");
}

function octal(buf: Buffer, start: number, len: number): number {
  const s = buf
    .subarray(start, start + len)
    .toString("latin1")
    .replace(/[\0 ]+$/g, "")
    .trim();
  return s === "" ? 0 : Number.parseInt(s, 8);
}

/** fromTarGz returns the regular file name at the archive's top level. */
export function fromTarGz(archive: Buffer, name: string): Buffer {
  const tar = gunzipSync(archive, { maxOutputLength: maxFileSize * 2 });
  let off = 0;
  let longName: string | undefined;
  while (off + 512 <= tar.length) {
    const header = tar.subarray(off, off + 512);
    if (header.every((b) => b === 0)) {
      break;
    }
    let entry = header.subarray(0, 100).toString("utf8").replace(/\0.*$/s, "");
    const prefix = header.subarray(345, 500).toString("utf8").replace(/\0.*$/s, "");
    if (prefix && header.subarray(257, 262).toString("latin1") === "ustar") {
      entry = `${prefix}/${entry}`;
    }
    if (longName !== undefined) {
      entry = longName;
      longName = undefined;
    }
    const size = octal(header, 124, 12);
    const type = String.fromCharCode(header[156] ?? 0);
    if (!Number.isSafeInteger(size) || size < 0 || size > maxFileSize) {
      throw new Error("tar entry too large");
    }
    const data = tar.subarray(off + 512, off + 512 + size);
    if (data.length !== size) {
      throw new Error("truncated tar archive");
    }
    if (type === "L") {
      longName = data.toString("utf8").replace(/\0.*$/s, "");
    } else if ((type === "0" || type === "\0") && baseName(entry) === name) {
      return Buffer.from(data);
    }
    off += 512 + Math.ceil(size / 512) * 512;
  }
  throw new Error(`${name} not found in the archive`);
}

/** fromZip returns the file name at the archive's top level. */
export function fromZip(archive: Buffer, name: string): Buffer {
  // End of central directory: the last signature within the final 64 KiB.
  let eocd = -1;
  for (let i = archive.length - 22; i >= Math.max(0, archive.length - 22 - 0xffff); i--) {
    if (archive.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) {
    throw new Error("not a zip archive");
  }
  const count = archive.readUInt16LE(eocd + 10);
  let off = archive.readUInt32LE(eocd + 16);
  for (let n = 0; n < count; n++) {
    if (off + 46 > archive.length || archive.readUInt32LE(off) !== 0x02014b50) {
      throw new Error("corrupt zip central directory");
    }
    const method = archive.readUInt16LE(off + 10);
    const compSize = archive.readUInt32LE(off + 20);
    const size = archive.readUInt32LE(off + 24);
    const nameLen = archive.readUInt16LE(off + 28);
    const extraLen = archive.readUInt16LE(off + 30);
    const commentLen = archive.readUInt16LE(off + 32);
    const local = archive.readUInt32LE(off + 42);
    const entry = archive.subarray(off + 46, off + 46 + nameLen).toString("utf8");
    off += 46 + nameLen + extraLen + commentLen;
    if (baseName(entry) !== name) {
      continue;
    }
    if (size > maxFileSize || compSize > maxFileSize) {
      throw new Error("zip entry too large");
    }
    if (local + 30 > archive.length || archive.readUInt32LE(local) !== 0x04034b50) {
      throw new Error("corrupt zip entry");
    }
    const start = local + 30 + archive.readUInt16LE(local + 26) + archive.readUInt16LE(local + 28);
    const comp = archive.subarray(start, start + compSize);
    if (comp.length !== compSize) {
      throw new Error("truncated zip archive");
    }
    let data: Buffer;
    if (method === 0) {
      data = Buffer.from(comp);
    } else if (method === 8) {
      data = inflateRawSync(comp, { maxOutputLength: maxFileSize });
    } else {
      throw new Error(`unsupported zip compression method ${method}`);
    }
    if (data.length !== size) {
      throw new Error("zip entry has the wrong size");
    }
    return data;
  }
  throw new Error(`${name} not found in the archive`);
}
