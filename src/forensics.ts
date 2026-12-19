import { createHash } from "node:crypto";
import type { BinaryForensicsReport, BinaryFormat, BinarySectionInfo } from "./types.js";

/**
 * Computes Shannon entropy (0.0 .. 8.0 bits/byte).
 * Values > 7.0 strongly indicate encryption, compression, or obfuscated/packed payloads.
 */
export function computeShannonEntropy(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  const freq = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) {
    freq[bytes[i]!]! += 1;
  }
  let entropy = 0;
  const len = bytes.length;
  for (let b = 0; b < 256; b++) {
    const count = freq[b]!;
    if (count === 0) continue;
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 1000) / 1000;
}

export function extractAsciiStrings(bytes: Uint8Array, minLen = 4, maxStrings = 30): string[] {
  const out: string[] = [];
  let cur = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    if (b >= 0x20 && b <= 0x7e) {
      cur += String.fromCharCode(b);
    } else {
      if (cur.length >= minLen) {
        out.push(cur);
        if (out.length >= maxStrings) return out;
      }
      cur = "";
    }
  }
  if (cur.length >= minLen && out.length < maxStrings) out.push(cur);
  return out;
}

export function formatHexDump(bytes: Uint8Array, maxBytes = 256): string {
  const limit = Math.min(bytes.length, maxBytes);
  const lines: string[] = [];
  for (let off = 0; off < limit; off += 16) {
    const hexParts: string[] = [];
    let ascii = "";
    for (let j = 0; j < 16; j++) {
      if (off + j < limit) {
        const b = bytes[off + j]!;
        hexParts.push(b.toString(16).padStart(2, "0"));
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
      } else {
        hexParts.push("  ");
        ascii += " ";
      }
    }
    const addr = off.toString(16).padStart(8, "0");
    lines.push(`${addr}  ${hexParts.slice(0, 8).join(" ")}  ${hexParts.slice(8).join(" ")}  |${ascii}|`);
  }
  return lines.join("\n");
}

function readU16LE(b: Uint8Array, o: number): number {
  return (b[o] ?? 0) | ((b[o + 1] ?? 0) << 8);
}

function readU32LE(b: Uint8Array, o: number): number {
  return (
    ((b[o] ?? 0) |
      ((b[o + 1] ?? 0) << 8) |
      ((b[o + 2] ?? 0) << 16) |
      ((b[o + 3] ?? 0) << 24)) >>>
    0
  );
}

function readU64LEHex(b: Uint8Array, o: number): string {
  const lo = readU32LE(b, o).toString(16).padStart(8, "0");
  const hi = readU32LE(b, o + 4).toString(16).padStart(8, "0");
  return `0x${hi}${lo}`;
}

function parsePeForensics(bytes: Uint8Array): {
  format: BinaryFormat;
  architecture?: string;
  entryPoint?: string;
  sections: BinarySectionInfo[];
} {
  if (bytes.length < 0x40) return { format: "UNKNOWN", sections: [] };
  const peOffset = readU32LE(bytes, 0x3c);
  if (
    peOffset + 24 > bytes.length ||
    bytes[peOffset] !== 0x50 ||
    bytes[peOffset + 1] !== 0x45 ||
    bytes[peOffset + 2] !== 0x00 ||
    bytes[peOffset + 3] !== 0x00
  ) {
    return { format: "UNKNOWN", sections: [] };
  }

  const machine = readU16LE(bytes, peOffset + 4);
  const numSections = readU16LE(bytes, peOffset + 6);
  const optHeaderSize = readU16LE(bytes, peOffset + 20);
  const optOffset = peOffset + 24;
  const optMagic = optOffset + 2 <= bytes.length ? readU16LE(bytes, optOffset) : 0;
  const format: BinaryFormat = optMagic === 0x20b ? "PE32+" : "PE32";

  const archMap: Record<number, string> = {
    0x014c: "x86 (i386)",
    0x8664: "x86_64 (AMD64)",
    0xaa64: "ARM64 (AArch64)",
  };
  const entryRva = optOffset + 20 <= bytes.length ? readU32LE(bytes, optOffset + 16) : 0;

  const sections: BinarySectionInfo[] = [];
  const secTableStart = optOffset + optHeaderSize;
  for (let i = 0; i < numSections; i++) {
    const base = secTableStart + i * 40;
    if (base + 40 > bytes.length) break;
    let name = "";
    for (let k = 0; k < 8; k++) {
      const ch = bytes[base + k] ?? 0;
      if (ch === 0) break;
      name += String.fromCharCode(ch);
    }
    const rawSize = readU32LE(bytes, base + 16);
    const rawPtr = readU32LE(bytes, base + 20);
    const chars = readU32LE(bytes, base + 36);
    const slice = bytes.subarray(rawPtr, Math.min(bytes.length, rawPtr + rawSize));
    const entropy = computeShannonEntropy(slice);
    const flags = [
      chars & 0x20000000 ? "X" : "-",
      chars & 0x40000000 ? "R" : "-",
      chars & 0x80000000 ? "W" : "-",
    ].join("");
    sections.push({
      name: name || `.sec${i}`,
      offset: rawPtr,
      size: rawSize,
      entropy,
      suspiciousPacked: entropy >= 7.0 && rawSize >= 256,
      flags,
    });
  }

  return {
    format,
    architecture: archMap[machine] ?? `0x${machine.toString(16)}`,
    entryPoint: `0x${entryRva.toString(16)}`,
    sections,
  };
}

function parseElfForensics(bytes: Uint8Array): {
  format: BinaryFormat;
  architecture?: string;
  entryPoint?: string;
  sections: BinarySectionInfo[];
} {
  if (bytes.length < 52) return { format: "UNKNOWN", sections: [] };
  const eiClass = bytes[4];
  const is64 = eiClass === 2;
  const format: BinaryFormat = is64 ? "ELF64" : "ELF32";
  const machine = readU16LE(bytes, 18);
  const archMap: Record<number, string> = {
    0x03: "x86",
    0x3e: "x86_64",
    0xb7: "AArch64",
    0xf3: "RISC-V",
  };
  const entryPoint = is64
    ? readU64LEHex(bytes, 24)
    : `0x${readU32LE(bytes, 24).toString(16)}`;

  const sections: BinarySectionInfo[] = [];
  const shoff = is64 ? readU32LE(bytes, 40) : readU32LE(bytes, 32);
  const shentsize = is64 ? readU16LE(bytes, 58) : readU16LE(bytes, 46);
  const shnum = is64 ? readU16LE(bytes, 60) : readU16LE(bytes, 48);

  if (shoff > 0 && shentsize >= 40 && shnum > 0 && shnum < 256) {
    for (let i = 0; i < shnum; i++) {
      const off = shoff + i * shentsize;
      if (off + shentsize > bytes.length) break;
      const secOffset = is64 ? readU32LE(bytes, off + 24) : readU32LE(bytes, off + 16);
      const secSize = is64 ? readU32LE(bytes, off + 32) : readU32LE(bytes, off + 20);
      if (secSize === 0 || secOffset >= bytes.length) continue;
      const slice = bytes.subarray(secOffset, Math.min(bytes.length, secOffset + secSize));
      const entropy = computeShannonEntropy(slice);
      sections.push({
        name: `section_${i}`,
        offset: secOffset,
        size: secSize,
        entropy,
        suspiciousPacked: entropy >= 7.0 && secSize >= 256,
      });
    }
  }

  return {
    format,
    architecture: archMap[machine] ?? `0x${machine.toString(16)}`,
    entryPoint,
    sections,
  };
}

export function analyzeBinaryForensics(bytes: Uint8Array): BinaryForensicsReport {
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const overallEntropy = computeShannonEntropy(bytes);
  const stringsSample = extractAsciiStrings(bytes);
  const hexPreview = formatHexDump(bytes, 192);

  // Detect WASM (\0asm)
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x00 &&
    bytes[1] === 0x61 &&
    bytes[2] === 0x73 &&
    bytes[3] === 0x6d
  ) {
    return {
      format: "WASM",
      fileSize: bytes.length,
      sha256,
      overallEntropy,
      architecture: "wasm32",
      sections: [],
      stringsSample,
      hexPreview,
    };
  }

  // Detect PE (MZ)
  if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    const pe = parsePeForensics(bytes);
    if (pe.format !== "UNKNOWN") {
      return {
        ...pe,
        fileSize: bytes.length,
        sha256,
        overallEntropy,
        stringsSample,
        hexPreview,
      };
    }
  }

  // Detect ELF (\x7fELF)
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x7f &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46
  ) {
    const elf = parseElfForensics(bytes);
    return {
      ...elf,
      fileSize: bytes.length,
      sha256,
      overallEntropy,
      stringsSample,
      hexPreview,
    };
  }

  // Detect Mach-O
  if (bytes.length >= 4) {
    const magic = readU32LE(bytes, 0);
    if (magic === 0xfeedface || magic === 0xfeedfacf || magic === 0xcafebabe) {
      return {
        format: "MACH-O",
        fileSize: bytes.length,
        sha256,
        overallEntropy,
        sections: [],
        stringsSample,
        hexPreview,
      };
    }
  }

  return {
    format: "UNKNOWN",
    fileSize: bytes.length,
    sha256,
    overallEntropy,
    sections: [],
    stringsSample,
    hexPreview,
  };
}
