import { decodeWasmModule } from "./wasm-decoder.js";
import { isSafeJsIdent } from "./wasm-lifter.js";
export const MEM_SEED_LIMIT = 512;
export const MEM_CHECK_LIMIT = 4096;
export const CORNER_I32 = [
    0, 1, -1, 2, -2, 7, -7, 127, 128, 255, 256, 1000, -1000, 10000,
    65535, -65536, 0x01000193, 0x7fffffff, -0x80000000, 0xdeadbeef | 0, 0x55555555,
];
export const CORNER_I64 = [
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
export const CORNER_F64 = [
    0,
    -0,
    1,
    -1,
    0.5,
    -0.5,
    3.141592653589793,
    1e12,
    -1e12,
    1e-9,
    Number.MAX_VALUE,
    Infinity,
    -Infinity,
    NaN,
];
export function toWasmArrayBuffer(bytes) {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    return copy.buffer;
}
export function createXorshift32(seed = 0x1337c0de) {
    let state = seed | 0;
    return () => {
        state ^= state << 13;
        state ^= state >>> 17;
        state ^= state << 5;
        return state | 0;
    };
}
export function formatVal(v) {
    if (typeof v === "string")
        return v;
    if (typeof v === "bigint")
        return `${v}n`;
    if (Object.is(v, -0))
        return "-0";
    if (Number.isNaN(v))
        return "NaN";
    if (!Number.isFinite(v))
        return String(v);
    return v;
}
export function valuesEqual(a, b, resultType) {
    if (typeof a === "bigint" || typeof b === "bigint") {
        try {
            return BigInt(a) === BigInt(b);
        }
        catch {
            return false;
        }
    }
    if (Number.isNaN(a) && Number.isNaN(b))
        return true;
    if (resultType === "f32")
        return Object.is(Math.fround(a), Math.fround(b));
    return Object.is(a, b);
}
export function randomValForType(t, nextInt) {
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
const EXTREME_I32 = [
    0, 1, -1, 0x7fffffff, -0x80000000, 2, -2, 255, 65535,
];
const EXTREME_I64 = [
    0n,
    1n,
    -1n,
    0x7fffffffffffffffn,
    -0x8000000000000000n,
    0x001fffffffffffffn, // 2^53 - 1
    0x0020000000000001n, // 2^53 + 1
    0x7fffffffn,
    -0x80000000n,
];
const EXTREME_F64 = [
    0,
    -0,
    1,
    -1,
    Infinity,
    -Infinity,
    NaN,
    0.5,
    Number.MAX_VALUE,
];
function extremesForType(t) {
    return t === "i64" ? EXTREME_I64 : t === "f32" || t === "f64" ? EXTREME_F64 : EXTREME_I32;
}
export function generateTypedVectors(paramTypes, count) {
    const vectors = [];
    const n = paramTypes.length;
    if (n === 0)
        return [[]];
    const cornersFor = (t) => t === "i64" ? CORNER_I64 : t === "f32" || t === "f64" ? CORNER_F64 : CORNER_I32;
    if (n === 1) {
        for (const v of cornersFor(paramTypes[0]))
            vectors.push([v]);
    }
    else if (n === 2) {
        const c0 = extremesForType(paramTypes[0]);
        const c1 = extremesForType(paramTypes[1]);
        for (const a of c0) {
            for (const b of c1)
                vectors.push([a, b]);
        }
    }
    else {
        // Inject critical extreme pairs into the first two parameters explicitly
        const e0 = extremesForType(paramTypes[0]);
        const e1 = extremesForType(paramTypes[1]);
        const tailZeros = paramTypes.slice(2).map((t) => extremesForType(t)[0]);
        const pairIndices = [
            [4, 2], // [INT_MIN, -1] / [INT64_MIN, -1n] / [Infinity, 1]
            [4, 0], // [INT_MIN, 0]
            [3, 2], // [INT_MAX, -1]
            [5, 6], // [2^53-1, 2^53+1] / [2, -2] / [-Infinity, NaN]
            [6, 6], // [NaN, NaN]
            [4, 5], // [Infinity, -Infinity]
            [0, 1], // [0, -0] / [0, 1]
        ];
        for (const [i0, i1] of pairIndices) {
            const a = e0[i0];
            const b = e1[i1];
            if (a !== undefined && b !== undefined) {
                vectors.push([a, b, ...tailZeros]);
            }
        }
        const coreSets = paramTypes.map((t) => extremesForType(t).slice(0, 4));
        for (const a of coreSets[0]) {
            for (const b of coreSets[1]) {
                for (const c of coreSets[2]) {
                    const tail = paramTypes.slice(3).map((t) => extremesForType(t)[0]);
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
export function diagnoseMismatch(inputs, expected, actual, paramTypes, memDiv) {
    if (typeof expected === "string" && expected.startsWith("TRAP")) {
        return `Trap divergence: WASM trapped (${expected}), but candidate returned ${formatVal(actual)} instead of throwing.`;
    }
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
export function buildProtectedMask(dataSegments, limit) {
    const mask = new Uint8Array(limit);
    for (const seg of dataSegments) {
        if (seg.passive)
            continue;
        const start = Math.max(0, seg.offset);
        const end = Math.min(limit, seg.offset + seg.bytes.length);
        for (let i = start; i < end; i++) {
            mask[i] = 1;
        }
    }
    return mask;
}
export function seedScratchMemory(buf, seed, protectedMask, windowSize = MEM_SEED_LIMIT) {
    const next = createXorshift32(seed || 0x517cc1b7);
    const limit = Math.min(buf.length, windowSize);
    for (let i = 0; i < limit; i++) {
        const b = next() & 0xff;
        if (protectedMask[i] === 0) {
            buf[i] = b;
        }
    }
}
export function findMemoryDivergence(wasmMem, candMem, limit = MEM_CHECK_LIMIT) {
    const len = Math.min(wasmMem.length, candMem.length, limit);
    for (let i = 0; i < len; i++) {
        if (wasmMem[i] !== candMem[i]) {
            return { offset: i, expectedByte: wasmMem[i], actualByte: candMem[i] };
        }
    }
    return undefined;
}
/**
 * Delta-minimizes a failing counterexample toward 0, 1, -1, or smallest magnitude
 * while preserving the exact behavioral divergence (QuickCheck / Hypothesis style).
 */
export function shrinkCounterexample(original, paramTypes, isFailing) {
    const best = [...original];
    for (let idx = 0; idx < best.length; idx++) {
        const t = paramTypes[idx] ?? "i32";
        const cur = best[idx];
        if (t === "i64" && typeof cur === "bigint") {
            const absBig = (x) => (x < 0n ? -x : x);
            const curAbs = absBig(cur);
            let hitUnit = false;
            for (const probe of [0n, 1n, -1n, 2n, -2n]) {
                if (probe === cur || absBig(probe) >= curAbs)
                    continue;
                const trial = [...best];
                trial[idx] = probe;
                if (isFailing(trial)) {
                    best[idx] = probe;
                    hitUnit = true;
                    break;
                }
            }
            if (!hitUnit && curAbs > 2n) {
                let lo = 0n;
                let hi = best[idx];
                for (let step = 0; step < 64; step++) {
                    const diff = hi - lo;
                    if (diff === 0n || diff === 1n || diff === -1n)
                        break;
                    const mid = lo + diff / 2n;
                    if (mid === lo || mid === hi)
                        break;
                    const trial = [...best];
                    trial[idx] = mid;
                    if (isFailing(trial)) {
                        best[idx] = mid;
                        hi = mid;
                    }
                    else {
                        lo = mid;
                    }
                }
            }
        }
        else if (typeof cur === "number" && Number.isFinite(cur)) {
            const curAbs = Math.abs(cur);
            let hitUnit = false;
            for (const probe of [0, 1, -1, 2, -2]) {
                if (Object.is(probe, cur) || Math.abs(probe) >= curAbs)
                    continue;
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
                let hi = best[idx] | 0;
                for (let step = 0; step < 34; step++) {
                    const diff = hi - lo;
                    if (Math.abs(diff) <= 1)
                        break;
                    const mid = (lo + Math.trunc(diff / 2)) | 0;
                    if (mid === lo || mid === hi)
                        break;
                    const trial = [...best];
                    trial[idx] = mid;
                    if (isFailing(trial)) {
                        best[idx] = mid;
                        hi = mid;
                    }
                    else {
                        lo = mid;
                    }
                }
            }
        }
    }
    return best;
}
function isNonTrapCodeError(errorName, err) {
    if (errorName === "ReferenceError" || errorName === "SyntaxError")
        return true;
    if (err instanceof ReferenceError || err instanceof SyntaxError)
        return true;
    return false;
}
function hasUnsafeHelperShadowing(candidateCode) {
    // Reject explicit redeclaration/assignment targeting browser global escape objects via export identifiers
    // (Runtime isolation in Node uses node:vm; in browsers, this prevents naive global-shadowing lifted stubs.)
    if (/\b(?:function|class|const|let|var)\s+(?:eval|Function|constructor|__proto__|globalThis|window|document|process)\b/.test(candidateCode)) {
        return "Candidate attempts to declare or shadow a forbidden global/helper identifier";
    }
    return undefined;
}
function compileCandidateInBrowser(candidateCode, exportName) {
    if (!isSafeJsIdent(exportName)) {
        throw new Error(`Invalid or unsafe export function identifier: ${exportName}`);
    }
    const unsafeReason = hasUnsafeHelperShadowing(candidateCode);
    if (unsafeReason) {
        throw new Error(unsafeReason);
    }
    const factory = new Function(`"use strict";\n${candidateCode}\n;if (typeof ${exportName} !== "function") { throw new Error("Function " + ${JSON.stringify(exportName)} + " not defined"); }\nreturn ${exportName};`);
    const fn = factory();
    return (args, mem) => {
        const res = mem ? fn(...args, mem) : fn(...args);
        if (typeof res === "bigint")
            return res;
        return Number(res);
    };
}
function computeFnUsesMemoryTransitive(modInfo, targetIndex) {
    if (!modInfo.hasMemory)
        return false;
    if (modInfo.dataSegments.length > 0)
        return true;
    const seen = new Set();
    const stack = [targetIndex];
    while (stack.length > 0) {
        const idx = stack.pop();
        if (seen.has(idx))
            continue;
        seen.add(idx);
        const fn = modInfo.functions.find((f) => f.index === idx);
        if (!fn)
            continue;
        for (const ins of fn.instructions) {
            if (ins.mnemonic.includes(".load") ||
                ins.mnemonic.includes(".store") ||
                ins.mnemonic.startsWith("memory.")) {
                return true;
            }
            if (ins.mnemonic === "call") {
                stack.push(Number(ins.immediates[0] ?? 0));
            }
        }
    }
    return false;
}
export function runOracleWithCompiler(options, compileCandidate) {
    const started = Date.now();
    const vectorCount = options.vectorCount ?? 1000;
    const maxCounterexamples = options.maxCounterexamples ?? 5;
    const doShrink = options.shrink ?? true;
    let paramTypes = options.paramTypes;
    let resultType = options.resultType;
    let usesMemory = false;
    let modInfo;
    try {
        modInfo = decodeWasmModule(options.wasmBytes);
        const fnInfo = modInfo.functions.find((f) => f.exportName === options.exportName);
        if (fnInfo) {
            paramTypes = paramTypes ?? fnInfo.signature.params;
            resultType = resultType ?? fnInfo.signature.results[0];
            usesMemory = computeFnUsesMemoryTransitive(modInfo, fnInfo.index);
        }
    }
    catch {
        // Fallback to caller-provided paramCount
    }
    const resolvedParamTypes = paramTypes ?? Array(options.paramCount ?? 0).fill("i32");
    const wasmModule = new WebAssembly.Module(toWasmArrayBuffer(options.wasmBytes));
    const instance = new WebAssembly.Instance(wasmModule);
    const wasmFn = instance.exports[options.exportName];
    if (typeof wasmFn !== "function") {
        throw new Error(`Exported WASM function "${options.exportName}" not found in binary.`);
    }
    const memExportName = modInfo?.memoryExportName ?? "memory";
    const rawMem = instance.exports[memExportName];
    const wasmMemory = rawMem instanceof WebAssembly.Memory ? rawMem : undefined;
    const checkMemory = usesMemory && wasmMemory !== undefined;
    let checkLen = 0;
    let initialStaticMem;
    let protectedMask;
    if (checkMemory && wasmMemory) {
        const view = new Uint8Array(wasmMemory.buffer);
        checkLen = Math.min(view.length, MEM_CHECK_LIMIT);
        initialStaticMem = new Uint8Array(view.subarray(0, checkLen));
        protectedMask = buildProtectedMask(modInfo?.dataSegments ?? [], checkLen);
    }
    let runner;
    try {
        const compiled = compileCandidate(options.candidateCode, options.exportName);
        runner = typeof compiled === "function" ? { call: compiled } : compiled;
    }
    catch (err) {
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
                    diagnosticHint: `Ensure candidate defines \`function ${isSafeJsIdent(options.exportName) ? options.exportName : "<export>"}(...)\` with valid JavaScript syntax.`,
                },
            ],
        };
    }
    const candidateFn = runner.call;
    const evaluateVector = (vec, memSeed) => {
        let candMem;
        let wasmMemView;
        if (checkMemory && wasmMemory && initialStaticMem && protectedMask) {
            wasmMemView = new Uint8Array(wasmMemory.buffer);
            wasmMemView.set(initialStaticMem, 0);
            seedScratchMemory(wasmMemView, memSeed, protectedMask, Math.min(checkLen, MEM_SEED_LIMIT));
            candMem = new Uint8Array(wasmMemView.subarray(0, checkLen));
        }
        let wasmTrapped = false;
        let wasmTrapMsg = "";
        let expected = 0;
        try {
            const raw = wasmFn(...vec);
            expected = typeof raw === "bigint" ? raw : Number(raw);
        }
        catch (err) {
            wasmTrapped = true;
            wasmTrapMsg = err instanceof Error ? err.message : String(err);
        }
        if (wasmTrapped) {
            try {
                const actual = candidateFn(vec, candMem);
                return {
                    matched: false,
                    expected: `TRAP: ${wasmTrapMsg}`,
                    actual,
                };
            }
            catch (err) {
                const errName = err instanceof Error ? err.name : undefined;
                const errMsg = err instanceof Error ? err.message : String(err);
                if (isNonTrapCodeError(errName, err)) {
                    return {
                        matched: false,
                        expected: `TRAP: ${wasmTrapMsg}`,
                        actual: `${errName ?? "Error"}: ${errMsg}`,
                    };
                }
                return {
                    matched: true,
                    expected: `TRAP: ${wasmTrapMsg}`,
                    actual: "TRAP",
                };
            }
        }
        let actual;
        try {
            actual = candidateFn(vec, candMem);
        }
        catch (err) {
            actual = err instanceof Error ? err.message : String(err);
            return { matched: false, expected, actual };
        }
        const memDiv = checkMemory && wasmMemView && candMem ? findMemoryDivergence(wasmMemView, candMem, checkLen) : undefined;
        const matched = valuesEqual(expected, actual, resultType) && !memDiv;
        return { matched, expected, actual, memDiv };
    };
    const vectors = generateTypedVectors(resolvedParamTypes, vectorCount);
    const counterexamples = [];
    const seenKeys = new Set();
    let passedVectors = 0;
    let tested = 0;
    const isTimeoutError = (msg) => {
        const s = String(msg ?? "").toLowerCase();
        return s.includes("timed out") || s.includes("timeout");
    };
    let timedOut = false;
    const recordFailure = (vec, memSeed, ev) => {
        if (isTimeoutError(ev.actual)) {
            timedOut = true;
        }
        if (counterexamples.length >= maxCounterexamples)
            return;
        let finalVec = vec;
        let finalEv = ev;
        let shrunkFrom;
        if (doShrink && !timedOut && resolvedParamTypes.length > 0) {
            const shrunk = shrinkCounterexample(vec, resolvedParamTypes, (trial) => {
                const r = evaluateVector(trial, memSeed);
                if (isTimeoutError(r.actual)) {
                    timedOut = true;
                    return false;
                }
                return !r.matched;
            });
            const changed = shrunk.some((v, idx) => !Object.is(v, vec[idx]));
            if (changed && !timedOut) {
                const checkShrunk = evaluateVector(shrunk, memSeed);
                if (!checkShrunk.matched) {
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
                actualCandidate: formatVal(finalEv.actual),
                shrunkFrom,
                memoryDivergence: finalEv.memDiv,
                diagnosticHint: diagnoseMismatch(finalVec, finalEv.expected, finalEv.actual, resolvedParamTypes, finalEv.memDiv),
            });
        }
    };
    const callBatch = runner.callBatch;
    if (callBatch) {
        const BATCH_SIZE = 50;
        for (let start = 0; start < vectors.length && !timedOut; start += BATCH_SIZE) {
            const end = Math.min(start + BATCH_SIZE, vectors.length);
            const batchLen = end - start;
            const wasmResults = [];
            const candInputs = [];
            const memSeeds = [];
            for (let i = start; i < end; i++) {
                const vec = vectors[i];
                const memSeed = 0x517cc1b7 ^ Math.imul(i + 1, 2654435761);
                memSeeds.push(memSeed);
                let candMem;
                let wasmMemView;
                if (checkMemory && wasmMemory && initialStaticMem && protectedMask) {
                    wasmMemView = new Uint8Array(wasmMemory.buffer);
                    wasmMemView.set(initialStaticMem, 0);
                    seedScratchMemory(wasmMemView, memSeed, protectedMask, Math.min(checkLen, MEM_SEED_LIMIT));
                    candMem = new Uint8Array(wasmMemView.subarray(0, checkLen));
                }
                let wasmTrapped = false;
                let wasmTrapMsg = "";
                let expected = 0;
                try {
                    const raw = wasmFn(...vec);
                    expected = typeof raw === "bigint" ? raw : Number(raw);
                }
                catch (err) {
                    wasmTrapped = true;
                    wasmTrapMsg = err instanceof Error ? err.message : String(err);
                }
                const afterMem = checkMemory && wasmMemView && !wasmTrapped ? new Uint8Array(wasmMemView.subarray(0, checkLen)) : undefined;
                wasmResults.push({ trapped: wasmTrapped, trapMsg: wasmTrapMsg, value: expected, afterMem });
                candInputs.push({ args: vec, mem: candMem });
            }
            let batchOut;
            try {
                batchOut = callBatch(candInputs);
            }
            catch (batchErr) {
                if (isTimeoutError(batchErr instanceof Error ? batchErr.message : batchErr)) {
                    tested += 1;
                    recordFailure(vectors[start], memSeeds[0], {
                        expected: wasmResults[0].trapped ? `TRAP: ${wasmResults[0].trapMsg}` : wasmResults[0].value,
                        actual: batchErr instanceof Error ? batchErr.message : String(batchErr),
                    });
                    break;
                }
                // Batch threw non-timeout error: fall back to single-vector evaluation to pinpoint the exact failing vector.
                batchOut = undefined;
            }
            if (!batchOut || batchOut.length !== batchLen) {
                for (let k = 0; k < batchLen && !timedOut; k++) {
                    const vec = vectors[start + k];
                    const memSeed = memSeeds[k];
                    const ev = evaluateVector(vec, memSeed);
                    tested += 1;
                    if (ev.matched) {
                        passedVectors += 1;
                    }
                    else {
                        recordFailure(vec, memSeed, ev);
                    }
                }
                continue;
            }
            for (let k = 0; k < batchLen && !timedOut; k++) {
                const vec = vectors[start + k];
                const memSeed = memSeeds[k];
                const wr = wasmResults[k];
                const cr = batchOut[k];
                tested += 1;
                if (wr.trapped) {
                    if (cr.ok) {
                        recordFailure(vec, memSeed, {
                            expected: `TRAP: ${wr.trapMsg}`,
                            actual: cr.value ?? 0,
                        });
                    }
                    else if (isNonTrapCodeError(cr.errorName)) {
                        recordFailure(vec, memSeed, {
                            expected: `TRAP: ${wr.trapMsg}`,
                            actual: `${cr.errorName ?? "Error"}: ${cr.error ?? "error"}`,
                        });
                    }
                    else {
                        passedVectors += 1;
                    }
                    continue;
                }
                if (!cr.ok) {
                    recordFailure(vec, memSeed, {
                        expected: wr.value,
                        actual: cr.error ?? "Candidate threw error",
                    });
                    continue;
                }
                const actualVal = cr.value ?? 0;
                const memDiv = checkMemory && wr.afterMem && cr.mem
                    ? findMemoryDivergence(wr.afterMem, cr.mem, checkLen)
                    : undefined;
                if (valuesEqual(wr.value, actualVal, resultType) && !memDiv) {
                    passedVectors += 1;
                }
                else {
                    recordFailure(vec, memSeed, {
                        expected: wr.value,
                        actual: actualVal,
                        memDiv,
                    });
                }
            }
        }
    }
    else {
        for (let i = 0; i < vectors.length && !timedOut; i++) {
            const vec = vectors[i];
            const memSeed = 0x517cc1b7 ^ Math.imul(i + 1, 2654435761);
            const ev = evaluateVector(vec, memSeed);
            tested += 1;
            if (ev.matched) {
                passedVectors += 1;
            }
            else {
                recordFailure(vec, memSeed, ev);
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
/**
 * Browser-isomorphic differential equivalence prover using native `WebAssembly.Instance`
 * + `new Function` (zero `node:vm` or Node.js dependencies).
 */
export function proveWasmEquivalenceBrowser(options) {
    return runOracleWithCompiler(options, compileCandidateInBrowser);
}
export { proveWasmEquivalenceBrowser as proveWasmEquivalence };
