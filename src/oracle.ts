import vm from "node:vm";
import { decodeWasmModule } from "./wasm-decoder.js";
import type {
  EquivalenceCounterexample,
  EquivalenceProof,
  MemoryDivergence,
  WasmValType,
} from "./types.js";

type RawVal = number | bigint;

const CORNER_I32: number[] = [
  0, 1, -1, 2, -2, 7, -7, 127, 128, 255, 256, 1000, -1000, 10000,
  65535, -65536, 0x01000193, 0x7fffffff, -0x80000000, 0xdeadbeef | 0, 0x55555555,
];

const CORNER_I64: bigint[] = [
  0n,
  1n,
  -1n,
  2n,
  -2n,
  255n,
  65535n,
  0x7fffffffn,
  -0x80000000n,
  0x100000000n,
  0x001fffffffffffffn, // 2^53 - 1
  0x0020000000000001n, // 2^53 + 1 (Number precision cliff)
  0x7fffffffffffffffn,
  -0x8000000000000000n,
  BigInt.asIntN(64, 0x9e3779b97f4a7c15n),
  BigInt.asIntN(64, 0xdeadbeefcafebaben),
];

const CORNER_F64: number[] = [0, -0, 1, -1, 0.5, -0.5, 3.141592653589793, 1e12, -1e12, 1e-9];

function createXorshift32(seed = 0x1337c0de): () => number {
  let state = seed | 0;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state | 0;
  };
}

function formatVal(v: RawVal): number | string {
  if (typeof v === "bigint") return `${v}n`;
  if (Object.is(v, -0)) return "-0";
  if (Number.isNaN(v)) return "NaN";
  if (!Number.isFinite(v)) return String(v);
  return v;
}

function valuesEqual(a: RawVal, b: RawVal, resultType?: WasmValType): boolean {
  if (typeof a === "bigint" || typeof b === "bigint") {
    try {
      return BigInt(a) === BigInt(b);
    } catch {
      return false;
    }
  }
  if (Number.isNaN(a) && Number.isNaN(b)) return true;
  if (resultType === "f32") return Object.is(Math.fround(a), Math.fround(b));
  return Object.is(a, b);
}

function randomValForType(t: WasmValType, nextInt: () => number): RawVal {
  if (t === "i64") {
    const hi = BigInt(nextInt());
    const lo = BigInt(nextInt() >>> 0);
    return BigInt.asIntN(64, (hi << 32n) | lo);
  }
  if (t === "f32" || t === "f64") {
    const v = nextInt() / 65536;
    return t === "f32" ? Math.fround(v) : v;
  }
  return nextInt();
}

function generateTypedVectors(paramTypes: WasmValType[], count: number): RawVal[][] {
  const vectors: RawVal[][] = [];
  const n = paramTypes.length;
  if (n === 0) return [[]];

  const cornersFor = (t: WasmValType): RawVal[] =>
    t === "i64" ? CORNER_I64 : t === "f32" || t === "f64" ? CORNER_F64 : CORNER_I32;

  if (n === 1) {
    for (const v of cornersFor(paramTypes[0]!)) vectors.push([v]);
  } else if (n === 2) {
    const c0 = cornersFor(paramTypes[0]!).slice(0, 9);
    const c1 = cornersFor(paramTypes[1]!).slice(0, 9);
    for (const a of c0) {
      for (const b of c1) vectors.push([a, b]);
    }
  } else {
    const coreSets = paramTypes.map((t) => cornersFor(t).slice(0, 4));
    for (const a of coreSets[0]!) {
      for (const b of coreSets[1]!) {
        for (const c of coreSets[2]!) {
          const tail = paramTypes.slice(3).map((t) => cornersFor(t)[0]!);
          vectors.push([a, b, c, ...tail]);
        }
      }
    }
  }

  const nextInt = createXorshift32(0x9e3779b9);
  while (vectors.length < count) {
    vectors.push(paramTypes.map((t) => randomValForType(t, nextInt)));
  }

  return vectors.slice(0, count);
}

function diagnoseMismatch(
  inputs: RawVal[],
  expected: RawVal,
  actual: RawVal | string,
  paramTypes: WasmValType[],
  memDiv?: MemoryDivergence,
): string {
  if (typeof actual === "string") {
    return `Candidate threw runtime error or timed out: ${actual}`;
  }
  if (memDiv) {
    return `Linear memory diverged at byte offset 0x${memDiv.offset.toString(16)}: WASM wrote 0x${memDiv.expectedByte.toString(16).padStart(2, "0")}, candidate wrote 0x${memDiv.actualByte.toString(16).padStart(2, "0")}.`;
  }
  if (typeof expected === "bigint" || paramTypes.includes("i64")) {
    return "64-bit i64 mismatch: ensure BigInt with `BigInt.asIntN(64, ...)` wraparound and `BigInt.asUintN(64, x) >> s` for unsigned logical right shifts (`i64.shr_u`).";
  }
  if (typeof expected === "number" && typeof actual === "number") {
    if ((expected | 0) === (actual | 0) && expected !== actual) {
      return "Missing 32-bit integer truncation: wrap final result with `(res | 0)`.";
    }
    if (inputs.some((v) => typeof v === "number" && v < 0)) {
      return "Mismatch on negative i32 input: check signed vs unsigned ops (`>>> 0`, `>>`, or `i32.rem_u`).";
    }
    if (inputs.some((v) => typeof v === "number" && Math.abs(v) > 65535)) {
      return "32-bit overflow mismatch on large integer: use `Math.imul(a, b)` for 32-bit wrapping multiplication and `| 0` for addition/subtraction.";
    }
  }
  return `Behavioral divergence on inputs (${inputs.map(formatVal).join(", ")}): WASM returned ${formatVal(expected)}, candidate returned ${formatVal(actual)}.`;
}

function seedMemoryBuffer(buf: Uint8Array, seed: number, windowSize = 512): void {
  const next = createXorshift32(seed || 0x517cc1b7);
  const limit = Math.min(buf.length, windowSize);
  for (let i = 0; i < limit; i++) {
    buf[i] = next() & 0xff;
  }
}

function findMemoryDivergence(wasmMem: Uint8Array, candMem: Uint8Array, limit = 512): MemoryDivergence | undefined {
  const len = Math.min(wasmMem.length, candMem.length, limit);
  for (let i = 0; i < len; i++) {
    if (wasmMem[i] !== candMem[i]) {
      return { offset: i, expectedByte: wasmMem[i]!, actualByte: candMem[i]! };
    }
  }
  return undefined;
}

function compileCandidateInVm(
  candidateCode: string,
  exportName: string,
): (args: RawVal[], mem?: Uint8Array) => RawVal {
  const sandbox: Record<string, unknown> = {
    Math,
    Number,
    BigInt,
    Int32Array,
    Uint32Array,
    Uint8Array,
    DataView,
    ArrayBuffer,
  };
  const ctx = vm.createContext(sandbox);
  const script = new vm.Script(
    `${candidateCode}\n;if (typeof ${exportName} !== "function") { throw new Error("Function ${exportName} not defined"); }\n${exportName};`,
  );
  const fn = script.runInContext(ctx, { timeout: 250 }) as (...a: unknown[]) => unknown;
  const invokeScript = new vm.Script("__fn(...__args)", { filename: "candidate-call.js" });

  return (args: RawVal[], mem?: Uint8Array): RawVal => {
    sandbox.__fn = fn;
    sandbox.__args = mem ? [...args, mem] : [...args];
    const res = invokeScript.runInContext(ctx, { timeout: 100 });
    if (typeof res === "bigint") return res;
    return Number(res);
  };
}

/**
 * Delta-minimizes a failing counterexample toward 0, 1, -1, or smallest magnitude
 * while preserving the exact behavioral divergence (QuickCheck / Hypothesis style).
 */
export function shrinkCounterexample(
  original: RawVal[],
  paramTypes: WasmValType[],
  isFailing: (vec: RawVal[]) => boolean,
): RawVal[] {
  const best = [...original];

  for (let idx = 0; idx < best.length; idx++) {
    const t = paramTypes[idx] ?? "i32";
    const cur = best[idx]!;

    if (t === "i64" && typeof cur === "bigint") {
      const absBig = (x: bigint) => (x < 0n ? -x : x);
      const curAbs = absBig(cur);
      let hitUnit = false;
      for (const probe of [0n, 1n, -1n, 2n, -2n]) {
        if (probe === cur || absBig(probe) >= curAbs) continue;
        const trial = [...best];
        trial[idx] = probe;
        if (isFailing(trial)) {
          best[idx] = probe;
          hitUnit = true;
          break;
        }
      }
      if (!hitUnit && curAbs > 2n) {
        // Exact binary search between 0n (non-failing) and best[idx] (failing)
        let lo = 0n;
        let hi = best[idx] as bigint;
        for (let step = 0; step < 64; step++) {
          const diff = hi - lo;
          if (diff === 0n || diff === 1n || diff === -1n) break;
          const mid = lo + diff / 2n;
          if (mid === lo || mid === hi) break;
          const trial = [...best];
          trial[idx] = mid;
          if (isFailing(trial)) {
            best[idx] = mid;
            hi = mid;
          } else {
            lo = mid;
          }
        }
      }
    } else if (typeof cur === "number" && Number.isFinite(cur)) {
      const curAbs = Math.abs(cur);
      let hitUnit = false;
      for (const probe of [0, 1, -1, 2, -2]) {
        if (Object.is(probe, cur) || Math.abs(probe) >= curAbs) continue;
        const trial = [...best];
        trial[idx] = probe;
        if (isFailing(trial)) {
          best[idx] = probe;
          hitUnit = true;
          break;
        }
      }
      if (!hitUnit && t === "i32" && curAbs > 2) {
        let lo = 0;
        let hi = (best[idx] as number) | 0;
        for (let step = 0; step < 34; step++) {
          const diff = hi - lo;
          if (Math.abs(diff) <= 1) break;
          const mid = (lo + Math.trunc(diff / 2)) | 0;
          if (mid === lo || mid === hi) break;
          const trial = [...best];
          trial[idx] = mid;
          if (isFailing(trial)) {
            best[idx] = mid;
            hi = mid;
          } else {
            lo = mid;
          }
        }
      }
    }
  }
  return best;
}

/**
 * Executes an opaque WebAssembly binary natively via V8 `WebAssembly.Instance`
 * against a lifted or AI-decompiled JavaScript candidate across 1,000+ adversarial
 * corner cases and fuzz vectors (supporting i32, i64 BigInt, f32/f64 & linear memory),
 * with automatic QuickCheck-style counterexample shrinking.
 */
export function proveWasmEquivalence(options: {
  wasmBytes: Uint8Array;
  exportName: string;
  paramCount?: number;
  paramTypes?: WasmValType[];
  resultType?: WasmValType;
  candidateCode: string;
  vectorCount?: number;
  maxCounterexamples?: number;
  shrink?: boolean;
}): EquivalenceProof {
  const started = Date.now();
  const vectorCount = options.vectorCount ?? 1000;
  const maxCounterexamples = options.maxCounterexamples ?? 5;
  const doShrink = options.shrink ?? true;

  let paramTypes = options.paramTypes;
  let resultType = options.resultType;
  let usesMemory = false;

  try {
    const modInfo = decodeWasmModule(options.wasmBytes);
    const fnInfo = modInfo.functions.find((f) => f.exportName === options.exportName);
    if (fnInfo) {
      paramTypes = paramTypes ?? fnInfo.signature.params;
      resultType = resultType ?? fnInfo.signature.results[0];
      usesMemory =
        modInfo.hasMemory &&
        fnInfo.instructions.some((ins) => ins.mnemonic.includes(".load") || ins.mnemonic.includes(".store"));
    }
  } catch {
    // Fallback to caller-provided paramCount
  }

  const resolvedParamTypes: WasmValType[] =
    paramTypes ?? Array(options.paramCount ?? 0).fill("i32" as WasmValType);

  const wasmModule = new WebAssembly.Module(Buffer.from(options.wasmBytes));
  const instance = new WebAssembly.Instance(wasmModule);
  const wasmFn = instance.exports[options.exportName];
  if (typeof wasmFn !== "function") {
    throw new Error(`Exported WASM function "${options.exportName}" not found in binary.`);
  }
  const wasmMemory = instance.exports.memory instanceof WebAssembly.Memory ? instance.exports.memory : undefined;
  const checkMemory = usesMemory && wasmMemory !== undefined;

  let candidateFn: (args: RawVal[], mem?: Uint8Array) => RawVal;
  try {
    candidateFn = compileCandidateInVm(options.candidateCode, options.exportName);
  } catch (err) {
    return {
      functionName: options.exportName,
      vectorsTested: 0,
      passedVectors: 0,
      equivalent: false,
      usesMemory: checkMemory,
      durationMs: Date.now() - started,
      counterexamples: [
        {
          inputs: [],
          expectedWasm: 0,
          actualCandidate: `Compile error: ${err instanceof Error ? err.message : String(err)}`,
          diagnosticHint: `Ensure candidate defines \`function ${options.exportName}(...)\` with valid JavaScript syntax.`,
        },
      ],
    };
  }

  const evaluateVector = (
    vec: RawVal[],
    memSeed: number,
  ):
    | { skipped: true }
    | {
        skipped: false;
        matched: boolean;
        expected: RawVal;
        actual: RawVal | string;
        memDiv?: MemoryDivergence;
      } => {
    let candMem: Uint8Array | undefined;
    let wasmMemView: Uint8Array | undefined;

    if (checkMemory && wasmMemory) {
      wasmMemView = new Uint8Array(wasmMemory.buffer);
      seedMemoryBuffer(wasmMemView, memSeed, 512);
      candMem = new Uint8Array(wasmMemView.subarray(0, 1024));
    }

    let expected: RawVal;
    try {
      const raw = (wasmFn as (...a: RawVal[]) => RawVal)(...vec);
      expected = typeof raw === "bigint" ? raw : Number(raw);
    } catch {
      return { skipped: true };
    }

    let actual: RawVal | string;
    try {
      actual = candidateFn(vec, candMem);
    } catch (err) {
      actual = err instanceof Error ? err.message : String(err);
      return { skipped: false, matched: false, expected, actual };
    }

    const memDiv =
      checkMemory && wasmMemView && candMem ? findMemoryDivergence(wasmMemView, candMem, 512) : undefined;
    const matched = valuesEqual(expected, actual, resultType) && !memDiv;
    return { skipped: false, matched, expected, actual, memDiv };
  };

  const vectors = generateTypedVectors(resolvedParamTypes, vectorCount);
  const counterexamples: EquivalenceCounterexample[] = [];
  const seenKeys = new Set<string>();
  let passedVectors = 0;
  let tested = 0;

  for (let i = 0; i < vectors.length; i++) {
    const vec = vectors[i]!;
    const memSeed = 0x517cc1b7 ^ Math.imul(i + 1, 2654435761);
    const ev = evaluateVector(vec, memSeed);
    if (ev.skipped) continue;
    tested += 1;

    if (ev.matched) {
      passedVectors += 1;
    } else if (counterexamples.length < maxCounterexamples) {
      let finalVec = vec;
      let finalEv = ev;
      let shrunkFrom: Array<number | string> | undefined;

      if (doShrink && resolvedParamTypes.length > 0) {
        const shrunk = shrinkCounterexample(vec, resolvedParamTypes, (trial) => {
          const r = evaluateVector(trial, memSeed);
          return !r.skipped && !r.matched;
        });
        const changed = shrunk.some((v, idx) => !Object.is(v, vec[idx]));
        if (changed) {
          const checkShrunk = evaluateVector(shrunk, memSeed);
          if (!checkShrunk.skipped && !checkShrunk.matched) {
            shrunkFrom = vec.map(formatVal);
            finalVec = shrunk;
            finalEv = checkShrunk;
          }
        }
      }

      const key = finalVec.map(formatVal).join(",");
      if (!seenKeys.has(key)) {
        seenKeys.add(key);
        counterexamples.push({
          inputs: finalVec.map(formatVal),
          expectedWasm: formatVal(finalEv.expected),
          actualCandidate: typeof finalEv.actual === "string" ? finalEv.actual : formatVal(finalEv.actual),
          shrunkFrom,
          memoryDivergence: finalEv.memDiv,
          diagnosticHint: diagnoseMismatch(finalVec, finalEv.expected, finalEv.actual, resolvedParamTypes, finalEv.memDiv),
        });
      }
    }
  }

  return {
    functionName: options.exportName,
    vectorsTested: tested,
    passedVectors,
    equivalent: tested > 0 && passedVectors === tested,
    usesMemory: checkMemory,
    durationMs: Date.now() - started,
    counterexamples,
  };
}
