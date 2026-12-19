/**
 * Minimal from-scratch WebAssembly 1.0 binary assembler used to synthesize genuine,
 * executable opaque `.wasm` challenge binaries (no external wasm compiler needed).
 */

function u32LEB(value: number): number[] {
  const out: number[] = [];
  let v = value >>> 0;
  do {
    let byte = v & 0x7f;
    v >>>= 7;
    if (v !== 0) byte |= 0x80;
    out.push(byte);
  } while (v !== 0);
  return out;
}

function i32LEB(value: number): number[] {
  const out: number[] = [];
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

function section(id: number, payload: number[]): number[] {
  return [id, ...u32LEB(payload.length), ...payload];
}

function encodeString(s: string): number[] {
  const bytes = [...new TextEncoder().encode(s)];
  return [...u32LEB(bytes.length), ...bytes];
}

const I32 = 0x7f;

export function assembleSingleExportWasm(options: {
  exportName: string;
  paramCount: number;
  extraI32Locals?: number;
  bodyOpcodes: number[];
}): Uint8Array {
  const magicAndVersion = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  const params = Array(options.paramCount).fill(I32);
  const typeSec = section(1, [0x01, 0x60, ...u32LEB(params.length), ...params, 0x01, I32]);
  const funcSec = section(3, [0x01, 0x00]);
  const exportSec = section(7, [0x01, ...encodeString(options.exportName), 0x00, 0x00]);

  const localDecls =
    options.extraI32Locals && options.extraI32Locals > 0
      ? [0x01, ...u32LEB(options.extraI32Locals), I32]
      : [0x00];

  const funcBody = [...localDecls, ...options.bodyOpcodes, 0x0b];
  const codeSec = section(10, [0x01, ...u32LEB(funcBody.length), ...funcBody]);

  return new Uint8Array([
    ...magicAndVersion,
    ...typeSec,
    ...funcSec,
    ...exportSec,
    ...codeSec,
  ]);
}

export interface DemoChallenge {
  id: string;
  exportName: string;
  title: string;
  description: string;
  wasmBytes: Uint8Array;
  /** Realistic buggy naive-LLM decompilation that FAILS on edge cases (demonstrates CEGIS catching & repairing it!) */
  naiveBuggyDecompilation: string;
  /** Repaired clean semantic decompilation */
  repairedSemanticDecompilation: string;
}

export function getDemoChallenges(): DemoChallenge[] {
  // 1. FNV-1a 32-bit hash mixing round: Math.imul(p0 ^ (p1 & 0xff), 16777619)
  const fnv1aBytes = assembleSingleExportWasm({
    exportName: "fnv1a_mix",
    paramCount: 2,
    bodyOpcodes: [
      0x20, 0x00, // local.get 0
      0x20, 0x01, // local.get 1
      0x41, ...i32LEB(0xff), // i32.const 255
      0x71, // i32.and
      0x73, // i32.xor
      0x41, ...i32LEB(16777619), // i32.const 0x01000193
      0x6c, // i32.mul
    ],
  });

  // 2. ARX Cipher Round: (rotl32(p0 ^ p1, 7) + Math.imul(p1, 3)) | 0
  const arxBytes = assembleSingleExportWasm({
    exportName: "arx_cipher_round",
    paramCount: 2,
    bodyOpcodes: [
      0x20, 0x00, // local.get 0
      0x20, 0x01, // local.get 1
      0x73, // i32.xor
      0x41, ...i32LEB(7), // i32.const 7
      0x77, // i32.rotl
      0x20, 0x01, // local.get 1
      0x41, ...i32LEB(3), // i32.const 3
      0x6c, // i32.mul
      0x6a, // i32.add
    ],
  });

  // 3. Iterative Unsigned Euclidean GCD Loop (block + loop + br_if + i32.rem_u)
  // locals: p0=a, p1=b, l2=tmp
  const gcdBytes = assembleSingleExportWasm({
    exportName: "gcd_iter",
    paramCount: 2,
    extraI32Locals: 1,
    bodyOpcodes: [
      0x02, 0x40, // block void
      0x03, 0x40, // loop void
      0x20, 0x01, // local.get b
      0x45, // i32.eqz
      0x0d, 0x01, // br_if 1 (break block when b == 0)
      0x20, 0x00, // local.get a
      0x20, 0x01, // local.get b
      0x70, // i32.rem_u
      0x21, 0x02, // local.set tmp
      0x20, 0x01, // local.get b
      0x21, 0x00, // local.set a
      0x20, 0x02, // local.get tmp
      0x21, 0x01, // local.set b
      0x0c, 0x00, // br 0 (continue loop)
      0x0b, // end loop
      0x0b, // end block
      0x20, 0x00, // local.get a
    ],
  });

  // 4. Branching Financial Fee Calculator with Clamping (if/else)
  // if (p0 <= 0) return 0; else fee = (p0 * p1) / 10000 (signed); if (fee > 5000) 5000 else fee
  const feeBytes = assembleSingleExportWasm({
    exportName: "fee_clamp_bps",
    paramCount: 2,
    extraI32Locals: 1,
    bodyOpcodes: [
      0x20, 0x00, // local.get amount
      0x41, ...i32LEB(0),
      0x4c, // i32.le_s (amount <= 0)
      0x04, I32, // if (result i32)
      0x41, ...i32LEB(0),
      0x05, // else
      0x20, 0x00, // amount
      0x20, 0x01, // bps
      0x6c, // i32.mul
      0x41, ...i32LEB(10000),
      0x6d, // i32.div_s
      0x22, 0x02, // local.tee fee
      0x41, ...i32LEB(5000),
      0x4a, // i32.gt_s (fee > 5000)
      0x04, I32,
      0x41, ...i32LEB(5000),
      0x05,
      0x20, 0x02,
      0x0b,
      0x0b,
    ],
  });

  return [
    {
      id: "fnv1a-hash",
      exportName: "fnv1a_mix",
      title: "FNV-1a 32-bit Hash Round (32-bit Multiplication Overflow Trap)",
      description:
        "Compiled WASM binary performing an FNV-1a mixing step. Naive JS decompilers omit Math.imul() and silently lose precision on large 32-bit inputs.",
      wasmBytes: fnv1aBytes,
      naiveBuggyDecompilation: `function fnv1a_mix(hash, byte) {\n  // BUG: standard JS '*' loses precision above 2^53 instead of 32-bit wrapping mul!\n  return ((hash ^ (byte & 0xff)) * 16777619) | 0;\n}`,
      repairedSemanticDecompilation: `function fnv1a_mix(hash, byte) {\n  const FNV_PRIME = 0x01000193;\n  return Math.imul((hash | 0) ^ (byte & 0xff), FNV_PRIME);\n}`,
    },
    {
      id: "arx-cipher",
      exportName: "arx_cipher_round",
      title: "ARX Symmetric Cipher Round (Bit-Rotate & Signed Wraparound)",
      description:
        "Compiled WASM Add-Rotate-XOR cipher round. Naive LLMs frequently use arithmetic right shift (>>) instead of unsigned shift (>>>) in rotl32.",
      wasmBytes: arxBytes,
      naiveBuggyDecompilation: `function arx_cipher_round(x, key) {\n  const mixed = x ^ key;\n  // BUG: signed >> sign-extends negative numbers instead of logical >>>!\n  const rotated = (mixed << 7) | (mixed >> 25);\n  return (rotated + Math.imul(key, 3)) | 0;\n}`,
      repairedSemanticDecompilation: `function arx_cipher_round(x, key) {\n  const mixed = (x | 0) ^ (key | 0);\n  const rotated = ((mixed << 7) | (mixed >>> 25)) | 0;\n  return (rotated + Math.imul(key | 0, 3)) | 0;\n}`,
    },
    {
      id: "euclidean-gcd",
      exportName: "gcd_iter",
      title: "Iterative Unsigned Euclidean GCD (Loop + br_if Control Flow)",
      description:
        "Compiled WASM loop using i32.rem_u. Naive JS decompilers use signed '%' which fails on negative i32 inputs.",
      wasmBytes: gcdBytes,
      naiveBuggyDecompilation: `function gcd_iter(a, b) {\n  // BUG: uses signed '%' instead of unsigned i32.rem_u!\n  a |= 0; b |= 0;\n  while (b !== 0) {\n    const t = a % b;\n    a = b;\n    b = t;\n  }\n  return a;\n}`,
      repairedSemanticDecompilation: `function gcd_iter(a, b) {\n  let x = a >>> 0;\n  let y = b >>> 0;\n  while (y !== 0) {\n    const rem = (x % y) >>> 0;\n    x = y;\n    y = rem;\n  }\n  return x | 0;\n}`,
    },
    {
      id: "fee-clamp",
      exportName: "fee_clamp_bps",
      title: "Branching Financial Basis-Points Fee Calculator (if/else + Clamping)",
      description:
        "Compiled WASM tiered fee logic with signed 32-bit overflow & truncation semantics.",
      wasmBytes: feeBytes,
      naiveBuggyDecompilation: `function fee_clamp_bps(amount, bps) {\n  if (amount <= 0) return 0;\n  // BUG: forgets Math.imul & Math.trunc!\n  const fee = Math.floor((amount * bps) / 10000);\n  return fee > 5000 ? 5000 : fee;\n}`,
      repairedSemanticDecompilation: `function fee_clamp_bps(amount, bps) {\n  const amt = amount | 0;\n  if (amt <= 0) return 0;\n  const fee = Math.trunc(Math.imul(amt, bps | 0) / 10000) | 0;\n  return fee > 5000 ? 5000 : fee;\n}`,
    },
  ];
}
