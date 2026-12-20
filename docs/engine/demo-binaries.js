/**
 * Minimal from-scratch WebAssembly 1.0 binary assembler used to synthesize genuine,
 * executable opaque `.wasm` challenge binaries (supports i32, i64, f64 & linear memory).
 */
function u32LEB(value) {
    const out = [];
    let v = value >>> 0;
    do {
        let byte = v & 0x7f;
        v >>>= 7;
        if (v !== 0)
            byte |= 0x80;
        out.push(byte);
    } while (v !== 0);
    return out;
}
function i32LEB(value) {
    const out = [];
    let v = value | 0;
    while (true) {
        const byte = v & 0x7f;
        v >>= 7;
        if ((v === 0 && (byte & 0x40) === 0) || (v === -1 && (byte & 0x40) !== 0)) {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
    return out;
}
function i64LEB(value) {
    const out = [];
    let v = BigInt.asIntN(64, value);
    while (true) {
        const byte = Number(v & 0x7fn);
        v >>= 7n;
        if ((v === 0n && (byte & 0x40) === 0) || (v === -1n && (byte & 0x40) !== 0)) {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
    return out;
}
function section(id, payload) {
    return [id, ...u32LEB(payload.length), ...payload];
}
function encodeString(s) {
    const bytes = [...new TextEncoder().encode(s)];
    return [...u32LEB(bytes.length), ...bytes];
}
function valTypeByte(t) {
    switch (t) {
        case "i64": return 0x7e;
        case "f32": return 0x7d;
        case "f64": return 0x7c;
        default: return 0x7f;
    }
}
const I32 = 0x7f;
export function assembleSingleExportWasm(options) {
    const magicAndVersion = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    const pTypes = options.paramTypes ?? Array(options.paramCount ?? 0).fill("i32");
    const rByte = valTypeByte(options.resultType ?? "i32");
    const typeSec = section(1, [0x01, 0x60, ...u32LEB(pTypes.length), ...pTypes.map(valTypeByte), 0x01, rByte]);
    const funcSec = section(3, [0x01, 0x00]);
    const memSec = options.memoryPages && options.memoryPages > 0
        ? section(5, [0x01, 0x00, ...u32LEB(options.memoryPages)])
        : [];
    const globalEntries = (options.globals ?? []).map((g) => {
        const initInstr = g.valType === "i64"
            ? [0x42, ...i64LEB(typeof g.initValue === "bigint" ? g.initValue : BigInt(g.initValue))]
            : [0x41, ...i32LEB(Number(g.initValue) | 0)];
        return [valTypeByte(g.valType), g.mutable ? 0x01 : 0x00, ...initInstr, 0x0b];
    });
    const globalSec = globalEntries.length > 0
        ? section(6, [...u32LEB(globalEntries.length), ...globalEntries.flat()])
        : [];
    const exportEntries = [[...encodeString(options.exportName), 0x00, 0x00]];
    if (options.memoryPages && options.memoryPages > 0) {
        exportEntries.push([...encodeString(options.memoryExportName ?? "memory"), 0x02, 0x00]);
    }
    const exportSec = section(7, [...u32LEB(exportEntries.length), ...exportEntries.flat()]);
    const extraLocals = [
        ...Array(options.extraI32Locals ?? 0).fill("i32"),
        ...(options.extraLocals ?? []),
    ];
    const localDecls = extraLocals.length > 0
        ? [...u32LEB(extraLocals.length), ...extraLocals.flatMap((t) => [0x01, valTypeByte(t)])]
        : [0x00];
    const funcBody = [...localDecls, ...options.bodyOpcodes, 0x0b];
    const codeSec = section(10, [0x01, ...u32LEB(funcBody.length), ...funcBody]);
    const dataEntries = (options.dataSegments ?? []).map((seg) => {
        const raw = [...seg.bytes];
        return [0x00, 0x41, ...i32LEB(seg.offset), 0x0b, ...u32LEB(raw.length), ...raw];
    });
    const dataSec = dataEntries.length > 0
        ? section(11, [...u32LEB(dataEntries.length), ...dataEntries.flat()])
        : [];
    return new Uint8Array([
        ...magicAndVersion,
        ...typeSec,
        ...funcSec,
        ...memSec,
        ...globalSec,
        ...exportSec,
        ...codeSec,
        ...dataSec,
    ]);
}
export function getDemoChallenges() {
    // 1. FNV-1a 32-bit hash mixing round
    const fnv1aBytes = assembleSingleExportWasm({
        exportName: "fnv1a_mix",
        paramCount: 2,
        bodyOpcodes: [
            0x20, 0x00,
            0x20, 0x01,
            0x41, ...i32LEB(0xff),
            0x71,
            0x73,
            0x41, ...i32LEB(16777619),
            0x6c,
        ],
    });
    // 2. ARX Cipher Round
    const arxBytes = assembleSingleExportWasm({
        exportName: "arx_cipher_round",
        paramCount: 2,
        bodyOpcodes: [
            0x20, 0x00,
            0x20, 0x01,
            0x73,
            0x41, ...i32LEB(7),
            0x77,
            0x20, 0x01,
            0x41, ...i32LEB(3),
            0x6c,
            0x6a,
        ],
    });
    // 3. Iterative Unsigned Euclidean GCD Loop
    const gcdBytes = assembleSingleExportWasm({
        exportName: "gcd_iter",
        paramCount: 2,
        extraI32Locals: 1,
        bodyOpcodes: [
            0x02, 0x40,
            0x03, 0x40,
            0x20, 0x01,
            0x45,
            0x0d, 0x01,
            0x20, 0x00,
            0x20, 0x01,
            0x70,
            0x21, 0x02,
            0x20, 0x01,
            0x21, 0x00,
            0x20, 0x02,
            0x21, 0x01,
            0x0c, 0x00,
            0x0b,
            0x0b,
            0x20, 0x00,
        ],
    });
    // 4. Branching Financial Fee Calculator with Clamping
    const feeBytes = assembleSingleExportWasm({
        exportName: "fee_clamp_bps",
        paramCount: 2,
        extraI32Locals: 1,
        bodyOpcodes: [
            0x20, 0x00,
            0x41, ...i32LEB(0),
            0x4c,
            0x04, I32,
            0x41, ...i32LEB(0),
            0x05,
            0x20, 0x00,
            0x20, 0x01,
            0x6c,
            0x41, ...i32LEB(10000),
            0x6d,
            0x22, 0x02,
            0x41, ...i32LEB(5000),
            0x4a,
            0x04, I32,
            0x41, ...i32LEB(5000),
            0x05,
            0x20, 0x02,
            0x0b,
            0x0b,
        ],
    });
    // 5. 64-bit SplitMix64 PRNG Finalizer (i64 -> i64)
    // z = state + 0x9e3779b97f4a7c15n; z = (z ^ (z >>> 30n)) * 0xbf58476d1ce4e5b9n; return z ^ (z >>> 31n);
    const splitmix64Bytes = assembleSingleExportWasm({
        exportName: "splitmix64_next",
        paramTypes: ["i64"],
        resultType: "i64",
        extraLocals: ["i64"],
        bodyOpcodes: [
            0x20, 0x00, // local.get state
            0x42, ...i64LEB(BigInt.asIntN(64, 0x9e3779b97f4a7c15n)),
            0x7c, // i64.add
            0x22, 0x01, // local.tee z
            0x20, 0x01,
            0x42, ...i64LEB(30n),
            0x88, // i64.shr_u
            0x85, // i64.xor
            0x42, ...i64LEB(BigInt.asIntN(64, 0xbf58476d1ce4e5b9n)),
            0x7e, // i64.mul
            0x22, 0x01, // local.tee z
            0x20, 0x01,
            0x42, ...i64LEB(31n),
            0x88, // i64.shr_u
            0x85, // i64.xor
        ],
    });
    // 6. Linear-Memory Rolling-Key XOR Stream Cipher (ptr, len, key) -> checksum
    // Clamps ptr to [0..255], len to [0..64] via mask so every fuzzer input stays safely in linear memory!
    // locals: p0=ptr, p1=len, p2=key, l3=i, l4=acc, l5=curByte
    const xorStreamBytes = assembleSingleExportWasm({
        exportName: "xor_stream_crypt",
        paramTypes: ["i32", "i32", "i32"],
        resultType: "i32",
        extraI32Locals: 3,
        memoryPages: 1,
        bodyOpcodes: [
            // p0 = p0 & 255; p1 = p1 & 63;
            0x20, 0x00, 0x41, ...i32LEB(255), 0x71, 0x21, 0x00,
            0x20, 0x01, 0x41, ...i32LEB(63), 0x71, 0x21, 0x01,
            0x02, 0x40, // block
            0x03, 0x40, // loop
            // if (i >= len) break
            0x20, 0x03, 0x20, 0x01, 0x4e, 0x0d, 0x01, // i >= len -> br_if 1
            // curByte = mem[ptr + i] ^ ((key + i * 31) & 0xff)
            0x20, 0x00, 0x20, 0x03, 0x6a, // ptr + i
            0x2d, 0x00, 0x00, // i32.load8_u align=0 offset=0
            0x20, 0x02, 0x20, 0x03, 0x41, ...i32LEB(31), 0x6c, 0x6a, // key + i * 31
            0x41, ...i32LEB(255), 0x71, // & 0xff
            0x73, // xor
            0x21, 0x05, // local.set curByte
            // mem[ptr + i] = curByte
            0x20, 0x00, 0x20, 0x03, 0x6a,
            0x20, 0x05,
            0x3a, 0x00, 0x00, // i32.store8
            // acc = (acc + curByte) | 0
            0x20, 0x04, 0x20, 0x05, 0x6a, 0x21, 0x04,
            // i = i + 1
            0x20, 0x03, 0x41, ...i32LEB(1), 0x6a, 0x21, 0x03,
            0x0c, 0x00, // br 0
            0x0b, // end loop
            0x0b, // end block
            0x20, 0x04, // return acc
        ],
    });
    // 7. Multi-Section .rodata S-Box Lookup Table + Section 6 Globals Byte Transform
    // Section 6 globals: global[0] = 0x200 (S-box table base in .rodata), global[1] = 0x5a (XOR salt)
    // Section 11 data segment: 16-byte PRESENT nibble S-box stored at linear memory 0x200..0x20f
    const presentSbox = [0xc, 0x5, 0x6, 0xb, 0x9, 0x0, 0xa, 0xd, 0x3, 0xe, 0xf, 0x8, 0x4, 0x7, 0x1, 0x2];
    const sboxRodataBytes = assembleSingleExportWasm({
        exportName: "sbox_rodata_transform",
        paramTypes: ["i32", "i32"],
        resultType: "i32",
        extraI32Locals: 4, // l2=i, l3=acc, l4=byte, l5=out
        memoryPages: 1,
        globals: [
            { valType: "i32", mutable: false, initValue: 0x200 },
            { valType: "i32", mutable: false, initValue: 0x5a },
        ],
        dataSegments: [{ offset: 0x200, bytes: presentSbox }],
        bodyOpcodes: [
            // p0 = p0 & 255; p1 = p1 & 31;
            0x20, 0x00, 0x41, ...i32LEB(255), 0x71, 0x21, 0x00,
            0x20, 0x01, 0x41, ...i32LEB(31), 0x71, 0x21, 0x01,
            0x02, 0x40, // block
            0x03, 0x40, // loop
            0x20, 0x02, 0x20, 0x01, 0x4e, 0x0d, 0x01, // if (i >= len) break
            // byte = mem[ptr + i]
            0x20, 0x00, 0x20, 0x02, 0x6a, 0x2d, 0x00, 0x00, 0x21, 0x04,
            // hi = mem[global[0] + ((byte >>> 4) & 15)] << 4
            0x23, 0x00, 0x20, 0x04, 0x41, ...i32LEB(4), 0x76, 0x41, ...i32LEB(15), 0x71, 0x6a, 0x2d, 0x00, 0x00,
            0x41, ...i32LEB(4), 0x74,
            // lo = mem[global[0] + (byte & 15)]
            0x23, 0x00, 0x20, 0x04, 0x41, ...i32LEB(15), 0x71, 0x6a, 0x2d, 0x00, 0x00,
            // out = ((hi << 4) | lo) ^ global[1]
            0x72, 0x23, 0x01, 0x73, 0x21, 0x05,
            // mem[ptr + i] = out
            0x20, 0x00, 0x20, 0x02, 0x6a, 0x20, 0x05, 0x3a, 0x00, 0x00,
            // acc = (acc + out) | 0
            0x20, 0x03, 0x20, 0x05, 0x6a, 0x21, 0x03,
            // i = i + 1
            0x20, 0x02, 0x41, ...i32LEB(1), 0x6a, 0x21, 0x02,
            0x0c, 0x00, // br 0
            0x0b, // end loop
            0x0b, // end block
            0x20, 0x03, // return acc
        ],
    });
    return [
        {
            id: "fnv1a-hash",
            exportName: "fnv1a_mix",
            title: "FNV-1a 32-bit Hash Round (32-bit Multiplication Overflow Trap)",
            description: "Compiled WASM binary performing an FNV-1a mixing step. Naive JS decompilers omit Math.imul() and silently lose precision on large 32-bit inputs.",
            wasmBytes: fnv1aBytes,
            naiveBuggyDecompilation: `function fnv1a_mix(hash, byte) {\n  // BUG: standard JS '*' loses precision above 2^53 instead of 32-bit wrapping mul!\n  return ((hash ^ (byte & 0xff)) * 16777619) | 0;\n}`,
            repairedSemanticDecompilation: `function fnv1a_mix(hash, byte) {\n  const FNV_PRIME = 0x01000193;\n  return Math.imul((hash | 0) ^ (byte & 0xff), FNV_PRIME);\n}`,
        },
        {
            id: "arx-cipher",
            exportName: "arx_cipher_round",
            title: "ARX Symmetric Cipher Round (Bit-Rotate & Signed Wraparound)",
            description: "Compiled WASM Add-Rotate-XOR cipher round. Naive LLMs frequently use arithmetic right shift (>>) instead of unsigned shift (>>>) in rotl32.",
            wasmBytes: arxBytes,
            naiveBuggyDecompilation: `function arx_cipher_round(x, key) {\n  const mixed = x ^ key;\n  // BUG: signed >> sign-extends negative numbers instead of logical >>>!\n  const rotated = (mixed << 7) | (mixed >> 25);\n  return (rotated + Math.imul(key, 3)) | 0;\n}`,
            repairedSemanticDecompilation: `function arx_cipher_round(x, key) {\n  const mixed = (x | 0) ^ (key | 0);\n  const rotated = ((mixed << 7) | (mixed >>> 25)) | 0;\n  return (rotated + Math.imul(key | 0, 3)) | 0;\n}`,
        },
        {
            id: "euclidean-gcd",
            exportName: "gcd_iter",
            title: "Iterative Unsigned Euclidean GCD (Loop + br_if Control Flow)",
            description: "Compiled WASM loop using i32.rem_u. Naive JS decompilers use signed '%' which fails on negative i32 inputs.",
            wasmBytes: gcdBytes,
            naiveBuggyDecompilation: `function gcd_iter(a, b) {\n  // BUG: uses signed '%' instead of unsigned i32.rem_u!\n  a |= 0; b |= 0;\n  while (b !== 0) {\n    const t = a % b;\n    a = b;\n    b = t;\n  }\n  return a;\n}`,
            repairedSemanticDecompilation: `function gcd_iter(a, b) {\n  let x = a >>> 0;\n  let y = b >>> 0;\n  while (y !== 0) {\n    const rem = (x % y) >>> 0;\n    x = y;\n    y = rem;\n  }\n  return x | 0;\n}`,
        },
        {
            id: "fee-clamp",
            exportName: "fee_clamp_bps",
            title: "Branching Financial Basis-Points Fee Calculator (if/else + Clamping)",
            description: "Compiled WASM tiered fee logic with signed 32-bit overflow & truncation semantics.",
            wasmBytes: feeBytes,
            naiveBuggyDecompilation: `function fee_clamp_bps(amount, bps) {\n  if (amount <= 0) return 0;\n  // BUG: forgets Math.imul & Math.trunc!\n  const fee = Math.floor((amount * bps) / 10000);\n  return fee > 5000 ? 5000 : fee;\n}`,
            repairedSemanticDecompilation: `function fee_clamp_bps(amount, bps) {\n  const amt = amount | 0;\n  if (amt <= 0) return 0;\n  const fee = Math.trunc(Math.imul(amt, bps | 0) / 10000) | 0;\n  return fee > 5000 ? 5000 : fee;\n}`,
        },
        {
            id: "splitmix64",
            exportName: "splitmix64_next",
            title: "SplitMix64 64-bit PRNG Finalizer (i64 BigInt + Unsigned Shift Trap)",
            description: "Compiled 64-bit WASM i64 function. Naive BigInt decompilers use signed `>>` instead of `BigInt.asUintN(64, z) >> 30n` and break on negative 64-bit states.",
            wasmBytes: splitmix64Bytes,
            naiveBuggyDecompilation: `function splitmix64_next(state) {\n  // BUG: uses signed BigInt >> instead of unsigned 64-bit logical shift!\n  let z = BigInt.asIntN(64, BigInt(state) + 0x9e3779b97f4a7c15n);\n  z = BigInt.asIntN(64, (z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n);\n  return BigInt.asIntN(64, z ^ (z >> 31n));\n}`,
            repairedSemanticDecompilation: `function splitmix64_next(state) {\n  let z = BigInt.asIntN(64, BigInt(state) + 0x9e3779b97f4a7c15n);\n  z = BigInt.asIntN(64, (z ^ (BigInt.asUintN(64, z) >> 30n)) * 0xbf58476d1ce4e5b9n);\n  return BigInt.asIntN(64, z ^ (BigInt.asUintN(64, z) >> 31n));\n}`,
        },
        {
            id: "xor-stream",
            exportName: "xor_stream_crypt",
            title: "Linear-Memory XOR Stream Cipher (In-Place Buffer Mutation + Checksum)",
            description: "Compiled WASM binary mutating linear memory in-place (`i32.load8_u` / `i32.store8`). The V8 Oracle verifies BOTH post-execution linear memory bytes and return checksum.",
            wasmBytes: xorStreamBytes,
            naiveBuggyDecompilation: `function xor_stream_crypt(ptr, len, key, mem) {\n  ptr &= 255; len &= 63;\n  let acc = 0;\n  for (let i = 0; i < len; i++) {\n    // BUG: forgets rolling key step (i * 31) and corrupts linear memory!\n    const b = (mem[ptr + i] ^ (key & 0xff)) & 0xff;\n    mem[ptr + i] = b;\n    acc = (acc + b) | 0;\n  }\n  return acc;\n}`,
            repairedSemanticDecompilation: `function xor_stream_crypt(ptr, len, key, mem) {\n  ptr &= 255; len &= 63;\n  let acc = 0;\n  for (let i = 0; i < len; i++) {\n    const k = (key + Math.imul(i, 31)) & 0xff;\n    const b = (mem[ptr + i] ^ k) & 0xff;\n    mem[ptr + i] = b;\n    acc = (acc + b) | 0;\n  }\n  return acc;\n}`,
        },
        {
            id: "sbox-rodata",
            exportName: "sbox_rodata_transform",
            title: "Multi-Section .rodata S-Box Lookup + Global Salt Transform",
            description: "Compiled multi-section WASM binary combining Section 6 globals (S-box base pointer 0x200 & key salt 0x5a) with a Section 11 .rodata PRESENT nibble S-box table. Verifies data-segment preservation, global lifting, and in-place linear memory equivalence.",
            wasmBytes: sboxRodataBytes,
            naiveBuggyDecompilation: `function sbox_rodata_transform(ptr, len, mem) {\n  ptr &= 255; len &= 31;\n  let acc = 0;\n  for (let i = 0; i < len; i++) {\n    const b = mem[ptr + i];\n    // BUG: omits Section 6 global XOR salt (0x5a) after S-box lookup!\n    const hi = mem[0x200 + ((b >>> 4) & 0xf)];\n    const lo = mem[0x200 + (b & 0xf)];\n    const out = ((hi << 4) | lo) & 0xff;\n    mem[ptr + i] = out;\n    acc = (acc + out) | 0;\n  }\n  return acc;\n}`,
            repairedSemanticDecompilation: `function sbox_rodata_transform(ptr, len, mem) {\n  ptr &= 255; len &= 31;\n  const SBOX_BASE = 0x200;\n  const SALT = 0x5a;\n  let acc = 0;\n  for (let i = 0; i < len; i++) {\n    const b = mem[ptr + i];\n    const hi = mem[SBOX_BASE + ((b >>> 4) & 0xf)];\n    const lo = mem[SBOX_BASE + (b & 0xf)];\n    const out = (((hi << 4) | lo) ^ SALT) & 0xff;\n    mem[ptr + i] = out;\n    acc = (acc + out) | 0;\n  }\n  return acc;\n}`,
        },
    ];
}
