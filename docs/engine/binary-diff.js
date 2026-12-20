import { buildProtectedMask, findMemoryDivergence, formatVal, generateTypedVectors, MEM_CHECK_LIMIT, MEM_SEED_LIMIT, seedScratchMemory, shrinkCounterexample, toWasmArrayBuffer, valuesEqual, } from "./browser-oracle.js";
import { analyzeBinaryForensics } from "./forensics.js";
import { decodeWasmModule } from "./wasm-decoder.js";
function opcodeBigramJaccard(a, b) {
    const bigrams = (fn) => {
        const out = new Set();
        const ms = fn.instructions.map((i) => i.mnemonic);
        if (ms.length === 1)
            out.add(ms[0]);
        for (let i = 0; i < ms.length - 1; i++) {
            out.add(`${ms[i]}->${ms[i + 1]}`);
        }
        return out;
    };
    const sa = bigrams(a);
    const sb = bigrams(b);
    if (sa.size === 0 && sb.size === 0)
        return 1;
    let inter = 0;
    for (const x of sa)
        if (sb.has(x))
            inter += 1;
    const union = sa.size + sb.size - inter;
    return union === 0 ? 1 : Number((inter / union).toFixed(4));
}
function diffTwoWasmExports(leftBytes, rightBytes, leftMod, rightMod, exportName, paramTypes, resultType, vectorCount) {
    const leftInst = new WebAssembly.Instance(new WebAssembly.Module(toWasmArrayBuffer(leftBytes)));
    const rightInst = new WebAssembly.Instance(new WebAssembly.Module(toWasmArrayBuffer(rightBytes)));
    const lFn = leftInst.exports[exportName];
    const rFn = rightInst.exports[exportName];
    if (typeof lFn !== "function" || typeof rFn !== "function") {
        return { equivalent: false, tested: 0 };
    }
    const lMemRaw = leftInst.exports[leftMod.memoryExportName ?? "memory"];
    const rMemRaw = rightInst.exports[rightMod.memoryExportName ?? "memory"];
    const leftMem = lMemRaw instanceof WebAssembly.Memory ? lMemRaw : undefined;
    const rightMem = rMemRaw instanceof WebAssembly.Memory ? rMemRaw : undefined;
    const checkMemory = leftMem !== undefined && rightMem !== undefined;
    let checkLen = 0;
    let leftInitMem;
    let rightInitMem;
    let leftProtected;
    let rightProtected;
    if (checkMemory && leftMem && rightMem) {
        const lv = new Uint8Array(leftMem.buffer);
        const rv = new Uint8Array(rightMem.buffer);
        checkLen = Math.min(lv.length, rv.length, MEM_CHECK_LIMIT);
        leftInitMem = new Uint8Array(lv.subarray(0, checkLen));
        rightInitMem = new Uint8Array(rv.subarray(0, checkLen));
        leftProtected = buildProtectedMask(leftMod.dataSegments, checkLen);
        rightProtected = buildProtectedMask(rightMod.dataSegments, checkLen);
    }
    const vectors = generateTypedVectors(paramTypes, vectorCount);
    const diverges = (vec, memSeed) => {
        let lView;
        let rView;
        if (checkMemory && leftMem && rightMem && leftInitMem && rightInitMem && leftProtected && rightProtected) {
            lView = new Uint8Array(leftMem.buffer);
            rView = new Uint8Array(rightMem.buffer);
            lView.set(leftInitMem, 0);
            rView.set(rightInitMem, 0);
            const seedLen = Math.min(checkLen, MEM_SEED_LIMIT);
            seedScratchMemory(lView, memSeed, leftProtected, seedLen);
            seedScratchMemory(rView, memSeed, rightProtected, seedLen);
        }
        let lTrapped = false;
        let lErr = "";
        let lv = 0;
        try {
            const raw = lFn(...vec);
            lv = typeof raw === "bigint" ? raw : Number(raw);
        }
        catch (e) {
            lTrapped = true;
            lErr = e instanceof Error ? e.message : String(e);
        }
        let rTrapped = false;
        let rErr = "";
        let rv = 0;
        try {
            const raw = rFn(...vec);
            rv = typeof raw === "bigint" ? raw : Number(raw);
        }
        catch (e) {
            rTrapped = true;
            rErr = e instanceof Error ? e.message : String(e);
        }
        if (lTrapped && rTrapped) {
            return { diff: false };
        }
        if (lTrapped !== rTrapped) {
            return {
                diff: true,
                l: lTrapped ? `TRAP: ${lErr}` : lv,
                r: rTrapped ? `TRAP: ${rErr}` : rv,
            };
        }
        const memDiv = checkMemory && lView && rView ? findMemoryDivergence(lView, rView, checkLen) : undefined;
        const eq = valuesEqual(lv, rv, resultType) && !memDiv;
        return { diff: !eq, l: lv, r: rv, memDiv };
    };
    let tested = 0;
    for (let i = 0; i < vectors.length; i++) {
        const vec = vectors[i];
        const memSeed = 0x243f6a88 ^ Math.imul(i + 1, 2654435761);
        const res = diverges(vec, memSeed);
        tested += 1;
        if (res.diff && res.l !== undefined && res.r !== undefined) {
            const shrunk = shrinkCounterexample(vec, paramTypes, (trial) => diverges(trial, memSeed).diff);
            const shrunkRes = diverges(shrunk, memSeed);
            const finalL = shrunkRes.diff && shrunkRes.l !== undefined ? shrunkRes.l : res.l;
            const finalR = shrunkRes.diff && shrunkRes.r !== undefined ? shrunkRes.r : res.r;
            const finalMemDiv = shrunkRes.diff ? shrunkRes.memDiv : res.memDiv;
            const finalInputs = shrunkRes.diff ? shrunk : vec;
            return {
                equivalent: false,
                tested,
                firstDivergence: {
                    inputs: finalInputs.map(formatVal),
                    expectedWasm: formatVal(finalL),
                    actualCandidate: formatVal(finalR),
                    shrunkFrom: finalInputs.some((v, idx) => !Object.is(v, vec[idx])) ? vec.map(formatVal) : undefined,
                    memoryDivergence: finalMemDiv,
                    diagnosticHint: finalMemDiv
                        ? `Linear memory diverged at byte offset 0x${finalMemDiv.offset.toString(16)}: left=0x${finalMemDiv.expectedByte.toString(16).padStart(2, "0")}, right=0x${finalMemDiv.actualByte.toString(16).padStart(2, "0")}.`
                        : `Binary v1 and v2 diverge semantically on (${finalInputs.map(formatVal).join(", ")}): left=${formatVal(finalL)}, right=${formatVal(finalR)}.`,
                },
            };
        }
    }
    return { equivalent: true, tested };
}
/**
 * BinDiff-style structural + semantic binary differ for WebAssembly binaries.
 * Computes opcode bigram similarity AND proves via V8 differential execution whether
 * modified functions (including i32/i64/f32/f64, linear memory, and traps) are
 * semantically equivalent or pinpoints the exact shrunken divergence.
 */
function globalsEqual(a, b) {
    if (a.globals.length !== b.globals.length)
        return false;
    for (let i = 0; i < a.globals.length; i++) {
        const ga = a.globals[i];
        const gb = b.globals[i];
        if (ga.index !== gb.index || ga.valType !== gb.valType || ga.mutable !== gb.mutable) {
            return false;
        }
        if (typeof ga.initValue === "number" && typeof gb.initValue === "number") {
            if (!Object.is(ga.initValue, gb.initValue))
                return false;
        }
        else if (String(ga.initValue) !== String(gb.initValue)) {
            return false;
        }
    }
    return true;
}
function dataSegmentsEqual(a, b) {
    if (a.dataSegments.length !== b.dataSegments.length)
        return false;
    for (let i = 0; i < a.dataSegments.length; i++) {
        const sa = a.dataSegments[i];
        const sb = b.dataSegments[i];
        if (sa.offset !== sb.offset ||
            Boolean(sa.passive) !== Boolean(sb.passive) ||
            (sa.memoryIndex ?? 0) !== (sb.memoryIndex ?? 0) ||
            sa.bytes.length !== sb.bytes.length) {
            return false;
        }
        for (let j = 0; j < sa.bytes.length; j++) {
            if (sa.bytes[j] !== sb.bytes[j])
                return false;
        }
    }
    return true;
}
function computeTransitiveEffects(mod) {
    const usesGlobals = new Set();
    const usesMemory = new Set();
    const callees = new Map();
    for (const fn of mod.functions) {
        const calls = [];
        for (const ins of fn.instructions) {
            if (ins.mnemonic === "global.get" || ins.mnemonic === "global.set") {
                usesGlobals.add(fn.index);
            }
            else if (ins.mnemonic.includes(".load") ||
                ins.mnemonic.includes(".store") ||
                ins.mnemonic.startsWith("memory.")) {
                usesMemory.add(fn.index);
            }
            else if (ins.mnemonic === "call") {
                calls.push(Number(ins.immediates[0] ?? 0));
            }
        }
        callees.set(fn.index, calls);
    }
    let changed = true;
    while (changed) {
        changed = false;
        for (const [fnIdx, calls] of callees) {
            for (const target of calls) {
                if (usesGlobals.has(target) && !usesGlobals.has(fnIdx)) {
                    usesGlobals.add(fnIdx);
                    changed = true;
                }
                if (usesMemory.has(target) && !usesMemory.has(fnIdx)) {
                    usesMemory.add(fnIdx);
                    changed = true;
                }
            }
        }
    }
    return { usesGlobals, usesMemory };
}
export function diffWasmBinaries(leftBytes, rightBytes, vectorCount = 500) {
    const leftF = analyzeBinaryForensics(leftBytes);
    const rightF = analyzeBinaryForensics(rightBytes);
    const leftMod = decodeWasmModule(leftBytes);
    const rightMod = decodeWasmModule(rightBytes);
    const globalsIdentical = globalsEqual(leftMod, rightMod);
    const dataIdentical = dataSegmentsEqual(leftMod, rightMod);
    const leftEffects = computeTransitiveEffects(leftMod);
    const rightEffects = computeTransitiveEffects(rightMod);
    const leftByName = new Map();
    const rightByName = new Map();
    for (const f of leftMod.functions)
        leftByName.set(f.exportName ?? `func_${f.index}`, f);
    for (const f of rightMod.functions)
        rightByName.set(f.exportName ?? `func_${f.index}`, f);
    const allNames = new Set([...leftByName.keys(), ...rightByName.keys()]);
    const functions = [];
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
            const sigEqual = lf.signature.params.join(",") === rf.signature.params.join(",") &&
                lf.signature.results.join(",") === rf.signature.results.join(",");
            const localsEqual = lf.locals.length === rf.locals.length &&
                lf.locals.every((t, idx) => t === rf.locals[idx]);
            const identicalInstrs = lf.instructions.length === rf.instructions.length &&
                lf.instructions.every((ins, idx) => ins.opcode === rf.instructions[idx]?.opcode &&
                    ins.immediates.length === rf.instructions[idx]?.immediates.length &&
                    ins.immediates.every((im, j) => Object.is(im, rf.instructions[idx]?.immediates[j])));
            const touchesGlobals = leftEffects.usesGlobals.has(lf.index) || rightEffects.usesGlobals.has(rf.index);
            const touchesMemory = leftEffects.usesMemory.has(lf.index) || rightEffects.usesMemory.has(rf.index);
            const identicalBytes = identicalInstrs &&
                sigEqual &&
                localsEqual &&
                (!touchesGlobals || globalsIdentical) &&
                (!touchesMemory || dataIdentical);
            if (identicalBytes) {
                functions.push({
                    name,
                    status: "identical",
                    opcodeSimilarity: 1,
                    instructionDelta: 0,
                    semanticEquivalent: true,
                });
            }
            else if (lf.exportName && rf.exportName && sigEqual) {
                const sem = diffTwoWasmExports(leftBytes, rightBytes, leftMod, rightMod, lf.exportName, lf.signature.params, lf.signature.results[0], vectorCount);
                functions.push({
                    name,
                    status: sem.equivalent ? "modified_equivalent" : "modified_divergent",
                    opcodeSimilarity: sim,
                    instructionDelta: instrDelta,
                    semanticEquivalent: sem.equivalent,
                    vectorsTested: sem.tested,
                    firstDivergence: sem.firstDivergence,
                });
            }
            else {
                functions.push({
                    name,
                    status: "modified_divergent",
                    opcodeSimilarity: sim,
                    instructionDelta: instrDelta,
                });
            }
        }
    }
    const overallSimilarity = functions.length === 0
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
