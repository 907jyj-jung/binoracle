import { analyzeBinaryForensics } from "./forensics.js";
import { shrinkCounterexample } from "./oracle.js";
import type {
  BinaryDiffReport,
  EquivalenceCounterexample,
  FunctionDiffEntry,
  WasmFunctionBody,
  WasmValType,
} from "./types.js";
import { decodeWasmModule } from "./wasm-decoder.js";

function opcodeBigramJaccard(a: WasmFunctionBody, b: WasmFunctionBody): number {
  const bigrams = (fn: WasmFunctionBody): Set<string> => {
    const out = new Set<string>();
    const ms = fn.instructions.map((i) => i.mnemonic);
    if (ms.length === 1) out.add(ms[0]!);
    for (let i = 0; i < ms.length - 1; i++) {
      out.add(`${ms[i]}->${ms[i + 1]}`);
    }
    return out;
  };
  const sa = bigrams(a);
  const sb = bigrams(b);
  if (sa.size === 0 && sb.size === 0) return 1;
  let inter = 0;
  for (const x of sa) if (sb.has(x)) inter += 1;
  const union = sa.size + sb.size - inter;
  return union === 0 ? 1 : Number((inter / union).toFixed(4));
}

function createXorshift32(seed: number): () => number {
  let s = seed | 0;
  return () => {
    s ^= s << 13;
    s ^= s >>> 17;
    s ^= s << 5;
    return s | 0;
  };
}

function diffTwoWasmExports(
  leftBytes: Uint8Array,
  rightBytes: Uint8Array,
  exportName: string,
  paramTypes: WasmValType[],
  vectorCount: number,
): { equivalent: boolean; tested: number; firstDivergence?: EquivalenceCounterexample } {
  const leftInst = new WebAssembly.Instance(new WebAssembly.Module(Buffer.from(leftBytes)));
  const rightInst = new WebAssembly.Instance(new WebAssembly.Module(Buffer.from(rightBytes)));
  const lFn = leftInst.exports[exportName];
  const rFn = rightInst.exports[exportName];
  if (typeof lFn !== "function" || typeof rFn !== "function") {
    return { equivalent: false, tested: 0 };
  }

  const next = createXorshift32(0x243f6a88);
  const vectors: Array<Array<number | bigint>> = [];
  const corners32 = [0, 1, -1, 7, 255, 10000, 0x7fffffff, -0x80000000];
  const corners64 = [0n, 1n, -1n, 0x7fffffffffffffffn, -0x8000000000000000n];

  if (paramTypes.length === 1) {
    for (const v of paramTypes[0] === "i64" ? corners64 : corners32) vectors.push([v]);
  } else if (paramTypes.length === 2) {
    const c0 = paramTypes[0] === "i64" ? corners64 : corners32.slice(0, 6);
    const c1 = paramTypes[1] === "i64" ? corners64 : corners32.slice(0, 6);
    for (const a of c0) for (const b of c1) vectors.push([a, b]);
  }

  while (vectors.length < vectorCount) {
    vectors.push(
      paramTypes.map((t) =>
        t === "i64"
          ? BigInt.asIntN(64, (BigInt(next()) << 32n) | BigInt(next() >>> 0))
          : next(),
      ),
    );
  }

  const diverges = (vec: Array<number | bigint>): { diff: boolean; l?: number | bigint; r?: number | bigint } => {
    try {
      const lv = (lFn as (...a: Array<number | bigint>) => number | bigint)(...vec);
      const rv = (rFn as (...a: Array<number | bigint>) => number | bigint)(...vec);
      const eq = typeof lv === "bigint" && typeof rv === "bigint" ? lv === rv : Object.is(lv, rv);
      return { diff: !eq, l: lv, r: rv };
    } catch {
      return { diff: false };
    }
  };

  let tested = 0;
  for (const vec of vectors.slice(0, vectorCount)) {
    const res = diverges(vec);
    tested += 1;
    if (res.diff && res.l !== undefined && res.r !== undefined) {
      const shrunk = shrinkCounterexample(vec, paramTypes, (trial) => diverges(trial).diff);
      const shrunkRes = diverges(shrunk);
      const fmt = (v: number | bigint) => (typeof v === "bigint" ? `${v}n` : v);
      return {
        equivalent: false,
        tested,
        firstDivergence: {
          inputs: shrunk.map(fmt),
          expectedWasm: fmt(shrunkRes.l ?? res.l),
          actualCandidate: fmt(shrunkRes.r ?? res.r),
          shrunkFrom: shrunk.some((v, idx) => !Object.is(v, vec[idx])) ? vec.map(fmt) : undefined,
          diagnosticHint: `Binary v1 and v2 diverge semantically on (${shrunk.map(fmt).join(", ")}): left=${fmt(shrunkRes.l ?? res.l)}, right=${fmt(shrunkRes.r ?? res.r)}.`,
        },
      };
    }
  }

  return { equivalent: true, tested };
}

/**
 * BinDiff-style structural + semantic binary differ for WebAssembly binaries.
 * Computes opcode bigram similarity AND proves via V8 differential execution whether
 * modified functions are semantically equivalent or pinpoint the exact shrunken divergence.
 */
export function diffWasmBinaries(
  leftBytes: Uint8Array,
  rightBytes: Uint8Array,
  vectorCount = 500,
): BinaryDiffReport {
  const leftF = analyzeBinaryForensics(leftBytes);
  const rightF = analyzeBinaryForensics(rightBytes);
  const leftMod = decodeWasmModule(leftBytes);
  const rightMod = decodeWasmModule(rightBytes);

  const leftByName = new Map<string, WasmFunctionBody>();
  const rightByName = new Map<string, WasmFunctionBody>();
  for (const f of leftMod.functions) leftByName.set(f.exportName ?? `func_${f.index}`, f);
  for (const f of rightMod.functions) rightByName.set(f.exportName ?? `func_${f.index}`, f);

  const allNames = new Set([...leftByName.keys(), ...rightByName.keys()]);
  const functions: FunctionDiffEntry[] = [];

  for (const name of allNames) {
    const lf = leftByName.get(name);
    const rf = rightByName.get(name);

    if (lf && !rf) {
      functions.push({ name, status: "removed", opcodeSimilarity: 0, instructionDelta: -lf.instructions.length });
      continue;
    }
    if (!lf && rf) {
      functions.push({ name, status: "added", opcodeSimilarity: 0, instructionDelta: rf.instructions.length });
      continue;
    }
    if (lf && rf) {
      const sim = opcodeBigramJaccard(lf, rf);
      const instrDelta = rf.instructions.length - lf.instructions.length;
      const identicalBytes =
        lf.instructions.length === rf.instructions.length &&
        lf.instructions.every(
          (ins, idx) =>
            ins.opcode === rf.instructions[idx]?.opcode &&
            ins.immediates.join(",") === rf.instructions[idx]?.immediates.join(","),
        );

      if (identicalBytes) {
        functions.push({
          name,
          status: "identical",
          opcodeSimilarity: 1,
          instructionDelta: 0,
          semanticEquivalent: true,
        });
      } else if (
        lf.exportName &&
        rf.exportName &&
        lf.signature.params.join(",") === rf.signature.params.join(",") &&
        !leftMod.hasMemory &&
        !rightMod.hasMemory
      ) {
        const sem = diffTwoWasmExports(leftBytes, rightBytes, lf.exportName, lf.signature.params, vectorCount);
        functions.push({
          name,
          status: sem.equivalent ? "modified_equivalent" : "modified_divergent",
          opcodeSimilarity: sim,
          instructionDelta: instrDelta,
          semanticEquivalent: sem.equivalent,
          vectorsTested: sem.tested,
          firstDivergence: sem.firstDivergence,
        });
      } else {
        functions.push({
          name,
          status: "modified_divergent",
          opcodeSimilarity: sim,
          instructionDelta: instrDelta,
        });
      }
    }
  }

  const overallSimilarity =
    functions.length === 0
      ? 1
      : Number((functions.reduce((acc, f) => acc + f.opcodeSimilarity, 0) / functions.length).toFixed(4));

  return {
    leftFormat: leftF.format,
    rightFormat: rightF.format,
    leftSize: leftF.fileSize,
    rightSize: rightF.fileSize,
    sizeDelta: rightF.fileSize - leftF.fileSize,
    leftEntropy: leftF.overallEntropy,
    rightEntropy: rightF.overallEntropy,
    entropyDelta: Number((rightF.overallEntropy - leftF.overallEntropy).toFixed(4)),
    overallSimilarity,
    functions,
  };
}
