const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
/**
 * Pure-JS, zero-dependency FIPS 180-4 SHA-256 implementation (isomorphic across Node.js and browsers).
 */
export function computeSha256Hex(bytes) {
    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;
    const bitLenHi = Math.floor(bytes.length / 0x20000000);
    const bitLenLo = (bytes.length << 3) >>> 0;
    const paddedLen = ((bytes.length + 9 + 63) >> 6) << 6;
    const padded = new Uint8Array(paddedLen);
    padded.set(bytes);
    padded[bytes.length] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(paddedLen - 8, bitLenHi, false);
    view.setUint32(paddedLen - 4, bitLenLo, false);
    const w = new Uint32Array(64);
    for (let off = 0; off < paddedLen; off += 64) {
        for (let i = 0; i < 16; i++) {
            w[i] = view.getUint32(off + i * 4, false);
        }
        for (let i = 16; i < 64; i++) {
            const w15 = w[i - 15];
            const w2 = w[i - 2];
            const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
            const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
        }
        let a = h0;
        let b = h1;
        let c = h2;
        let d = h3;
        let e = h4;
        let f = h5;
        let g = h6;
        let h = h7;
        for (let i = 0; i < 64; i++) {
            const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
            const ch = (e & f) ^ (~e & g);
            const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
            const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const temp2 = (S0 + maj) >>> 0;
            h = g;
            g = f;
            f = e;
            e = (d + temp1) >>> 0;
            d = c;
            c = b;
            b = a;
            a = (temp1 + temp2) >>> 0;
        }
        h0 = (h0 + a) >>> 0;
        h1 = (h1 + b) >>> 0;
        h2 = (h2 + c) >>> 0;
        h3 = (h3 + d) >>> 0;
        h4 = (h4 + e) >>> 0;
        h5 = (h5 + f) >>> 0;
        h6 = (h6 + g) >>> 0;
        h7 = (h7 + h) >>> 0;
    }
    return [h0, h1, h2, h3, h4, h5, h6, h7]
        .map((x) => x.toString(16).padStart(8, "0"))
        .join("");
}
/**
 * Computes Shannon entropy (0.0 .. 8.0 bits/byte).
 * Values > 7.0 strongly indicate encryption, compression, or obfuscated/packed payloads.
 */
export function computeShannonEntropy(bytes) {
    if (bytes.length === 0)
        return 0;
    const freq = new Uint32Array(256);
    for (let i = 0; i < bytes.length; i++) {
        freq[bytes[i]] += 1;
    }
    let entropy = 0;
    const len = bytes.length;
    for (let b = 0; b < 256; b++) {
        const count = freq[b];
        if (count === 0)
            continue;
        const p = count / len;
        entropy -= p * Math.log2(p);
    }
    return Math.round(entropy * 1000) / 1000;
}
export function extractAsciiStrings(bytes, minLen = 4, maxStrings = 30) {
    const out = [];
    let cur = "";
    for (let i = 0; i < bytes.length; i++) {
        const b = bytes[i];
        if (b >= 0x20 && b <= 0x7e) {
            cur += String.fromCharCode(b);
        }
        else {
            if (cur.length >= minLen) {
                out.push(cur);
                if (out.length >= maxStrings)
                    return out;
            }
            cur = "";
        }
    }
    if (cur.length >= minLen && out.length < maxStrings)
        out.push(cur);
    return out;
}
export function formatHexDump(bytes, maxBytes = 256) {
    const limit = Math.min(bytes.length, maxBytes);
    const lines = [];
    for (let off = 0; off < limit; off += 16) {
        const hexParts = [];
        let ascii = "";
        for (let j = 0; j < 16; j++) {
            if (off + j < limit) {
                const b = bytes[off + j];
                hexParts.push(b.toString(16).padStart(2, "0"));
                ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
            }
            else {
                hexParts.push("  ");
                ascii += " ";
            }
        }
        const addr = off.toString(16).padStart(8, "0");
        lines.push(`${addr}  ${hexParts.slice(0, 8).join(" ")}  ${hexParts.slice(8).join(" ")}  |${ascii}|`);
    }
    return lines.join("\n");
}
function readU16LE(b, o) {
    return (b[o] ?? 0) | ((b[o + 1] ?? 0) << 8);
}
function readU32LE(b, o) {
    return (((b[o] ?? 0) |
        ((b[o + 1] ?? 0) << 8) |
        ((b[o + 2] ?? 0) << 16) |
        ((b[o + 3] ?? 0) << 24)) >>>
        0);
}
function readU64LE(b, o) {
    const lo = readU32LE(b, o);
    const hi = readU32LE(b, o + 4);
    if (hi > 0x1fffff)
        return Number.MAX_SAFE_INTEGER;
    return hi * 0x100000000 + lo;
}
function readU64LEHex(b, o) {
    const lo = readU32LE(b, o).toString(16).padStart(8, "0");
    const hi = readU32LE(b, o + 4).toString(16).padStart(8, "0");
    return `0x${hi}${lo}`;
}
function readCString(b, start, maxEnd) {
    if (start < 0 || start >= maxEnd || start >= b.length)
        return "";
    const end = Math.min(maxEnd, b.length);
    let out = "";
    for (let i = start; i < end; i++) {
        const ch = b[i];
        if (ch === 0)
            break;
        if (ch >= 0x20 && ch <= 0x7e)
            out += String.fromCharCode(ch);
        if (out.length >= 128)
            break;
    }
    return out;
}
function parsePeForensics(bytes) {
    if (bytes.length < 0x40)
        return { format: "UNKNOWN", sections: [] };
    const peOffset = readU32LE(bytes, 0x3c);
    if (peOffset + 24 > bytes.length ||
        bytes[peOffset] !== 0x50 ||
        bytes[peOffset + 1] !== 0x45 ||
        bytes[peOffset + 2] !== 0x00 ||
        bytes[peOffset + 3] !== 0x00) {
        return { format: "UNKNOWN", sections: [] };
    }
    const machine = readU16LE(bytes, peOffset + 4);
    const numSections = readU16LE(bytes, peOffset + 6);
    const optHeaderSize = readU16LE(bytes, peOffset + 20);
    const optOffset = peOffset + 24;
    const optMagic = optOffset + 2 <= bytes.length ? readU16LE(bytes, optOffset) : 0;
    const format = optMagic === 0x20b ? "PE32+" : "PE32";
    const archMap = {
        0x014c: "x86 (i386)",
        0x8664: "x86_64 (AMD64)",
        0xaa64: "ARM64 (AArch64)",
    };
    const entryRva = optOffset + 20 <= bytes.length ? readU32LE(bytes, optOffset + 16) : 0;
    const sections = [];
    const secTableStart = optOffset + optHeaderSize;
    for (let i = 0; i < numSections; i++) {
        const base = secTableStart + i * 40;
        if (base + 40 > bytes.length)
            break;
        let name = "";
        for (let k = 0; k < 8; k++) {
            const ch = bytes[base + k] ?? 0;
            if (ch === 0)
                break;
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
function parseElfForensics(bytes) {
    if (bytes.length < 52)
        return { format: "UNKNOWN", sections: [] };
    const eiClass = bytes[4];
    const is64 = eiClass === 2;
    if (is64 && bytes.length < 64)
        return { format: "UNKNOWN", sections: [] };
    const format = is64 ? "ELF64" : "ELF32";
    const machine = readU16LE(bytes, 18);
    const archMap = {
        0x03: "x86",
        0x3e: "x86_64",
        0xb7: "AArch64",
        0xf3: "RISC-V",
    };
    const entryPoint = is64
        ? readU64LEHex(bytes, 24)
        : `0x${readU32LE(bytes, 24).toString(16)}`;
    const sections = [];
    const shoff = is64 ? readU64LE(bytes, 40) : readU32LE(bytes, 32);
    const shentsize = is64 ? readU16LE(bytes, 58) : readU16LE(bytes, 46);
    const shnum = is64 ? readU16LE(bytes, 60) : readU16LE(bytes, 48);
    const shstrndx = is64 ? readU16LE(bytes, 62) : readU16LE(bytes, 50);
    const minEntSize = is64 ? 64 : 40;
    if (shoff > 0 && shoff < bytes.length && shentsize >= minEntSize && shnum > 0 && shnum < 1024) {
        let shstrOffset = -1;
        let shstrEnd = -1;
        if (shstrndx > 0 && shstrndx < shnum) {
            const strHeaderOff = shoff + shstrndx * shentsize;
            if (strHeaderOff + minEntSize <= bytes.length) {
                const strOff = is64 ? readU64LE(bytes, strHeaderOff + 24) : readU32LE(bytes, strHeaderOff + 16);
                const strSize = is64 ? readU64LE(bytes, strHeaderOff + 32) : readU32LE(bytes, strHeaderOff + 20);
                if (strOff < bytes.length && strSize > 0) {
                    shstrOffset = strOff;
                    shstrEnd = Math.min(bytes.length, strOff + strSize);
                }
            }
        }
        for (let i = 0; i < shnum; i++) {
            const off = shoff + i * shentsize;
            if (off + minEntSize > bytes.length)
                break;
            const shNameOff = readU32LE(bytes, off);
            const shFlags = is64 ? readU64LE(bytes, off + 8) : readU32LE(bytes, off + 8);
            const secOffset = is64 ? readU64LE(bytes, off + 24) : readU32LE(bytes, off + 16);
            const secSize = is64 ? readU64LE(bytes, off + 32) : readU32LE(bytes, off + 20);
            if (secSize === 0 || secOffset >= bytes.length)
                continue;
            const slice = bytes.subarray(secOffset, Math.min(bytes.length, secOffset + secSize));
            const entropy = computeShannonEntropy(slice);
            const resolvedName = shstrOffset >= 0 ? readCString(bytes, shstrOffset + shNameOff, shstrEnd) : "";
            const flags = [
                shFlags & 0x4 ? "X" : "-",
                shFlags & 0x2 ? "A" : "-",
                shFlags & 0x1 ? "W" : "-",
            ].join("");
            sections.push({
                name: resolvedName || `section_${i}`,
                offset: secOffset,
                size: secSize,
                entropy,
                suspiciousPacked: entropy >= 7.0 && secSize >= 256,
                flags,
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
export function analyzeBinaryForensics(bytes) {
    const sha256 = computeSha256Hex(bytes);
    const overallEntropy = computeShannonEntropy(bytes);
    const stringsSample = extractAsciiStrings(bytes);
    const hexPreview = formatHexDump(bytes, 192);
    // Detect WASM (\0asm)
    if (bytes.length >= 8 &&
        bytes[0] === 0x00 &&
        bytes[1] === 0x61 &&
        bytes[2] === 0x73 &&
        bytes[3] === 0x6d) {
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
    if (bytes.length >= 4 &&
        bytes[0] === 0x7f &&
        bytes[1] === 0x45 &&
        bytes[2] === 0x4c &&
        bytes[3] === 0x46) {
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
