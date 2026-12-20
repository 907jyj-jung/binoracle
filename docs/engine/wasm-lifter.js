import { formatDisassembly } from "./wasm-decoder.js";
/**
 * Inspects decoded WASM instructions for known cryptographic, hashing,
 * linear-memory stream, floating-point, and control-flow signatures.
 */
export function fingerprintWasmFunction(fn) {
    const fps = [];
    const consts32 = new Set();
    const consts64 = new Set();
    const mnemonics = new Set();
    for (const ins of fn.instructions) {
        mnemonics.add(ins.mnemonic);
        if (ins.mnemonic === "i32.const" && typeof ins.immediates[0] === "number") {
            consts32.add(ins.immediates[0] | 0);
        }
        else if (ins.mnemonic === "i64.const" && typeof ins.immediates[0] === "string") {
            consts64.add(ins.immediates[0]);
        }
    }
    if (consts32.has(16777619) || consts32.has(-2128831035)) {
        fps.push({
            algorithm: "FNV-1a 32-bit Hash",
            confidence: "high",
            evidence: "Contains canonical FNV-1a prime (0x01000193 = 16777619) or offset basis (0x811c9dc5).",
        });
    }
    if (consts32.has(-862048943) || consts32.has(461845907)) {
        fps.push({
            algorithm: "MurmurHash3 (32-bit)",
            confidence: "high",
            evidence: "Contains Murmur3 c1/c2 mixing constant (0xcc9e2d51 / 0x1b873593).",
        });
    }
    if (consts64.has("-7046029254386353131n") || // 0x9e3779b97f4a7c15
        consts64.has("-4658895280553007687n") || // 0xbf58476d1ce4e5b9
        consts64.has("-7723592293110705685n") // 0x94d049bb133111eb
    ) {
        fps.push({
            algorithm: "SplitMix64 64-bit PRNG / Hash Finalizer",
            confidence: "high",
            evidence: "Contains SplitMix64 golden-ratio gamma (0x9e3779b97f4a7c15) or Stafford Mix13 multiplier (0xbf58476d1ce4e5b9).",
        });
    }
    if ((mnemonics.has("i32.rotl") || mnemonics.has("i32.rotr")) && mnemonics.has("i32.xor") && mnemonics.has("i32.add")) {
        fps.push({
            algorithm: "ARX (Add-Rotate-XOR) Symmetric Cipher Round",
            confidence: "high",
            evidence: "Combines 32-bit bitwise rotation (rotl/rotr), XOR mixing, and modular addition.",
        });
    }
    if (mnemonics.has("global.get") &&
        (mnemonics.has("i32.load8_u") || mnemonics.has("i32.load8_s")) &&
        mnemonics.has("i32.store8")) {
        fps.push({
            algorithm: "S-Box / Lookup-Table Byte Substitution (Global + .rodata)",
            confidence: "high",
            evidence: "Combines WASM global pointer/salt (global.get) with indexed linear-memory lookup table loads and stores.",
        });
    }
    if (mnemonics.has("loop") &&
        (mnemonics.has("i32.load8_u") || mnemonics.has("i32.load8_s")) &&
        mnemonics.has("i32.store8") &&
        mnemonics.has("i32.xor")) {
        fps.push({
            algorithm: "Linear-Memory XOR Stream Cipher / Byte Buffer Transform",
            confidence: "high",
            evidence: "Loop performing in-place linear-memory byte load (i32.load8_u), XOR mixing, and byte store (i32.store8).",
        });
    }
    if (mnemonics.has("loop") && (mnemonics.has("i32.rem_u") || mnemonics.has("i32.rem_s"))) {
        fps.push({
            algorithm: "Iterative Euclidean Modulo / GCD Loop",
            confidence: "high",
            evidence: "Structured loop containing integer remainder (i32.rem_u / i32.rem_s) with conditional branch.",
        });
    }
    if ((mnemonics.has("if") || mnemonics.has("select")) && (mnemonics.has("i32.lt_s") || mnemonics.has("i32.gt_s"))) {
        fps.push({
            algorithm: "Conditional Range Clamping / Tiered Branching",
            confidence: "medium",
            evidence: "Signed comparison feeding conditional branch or select instruction.",
        });
    }
    if ([...mnemonics].some((m) => m.startsWith("f64.") || m.startsWith("f32."))) {
        fps.push({
            algorithm: "IEEE-754 Floating-Point Numerical Kernel",
            confidence: "medium",
            evidence: "Executes WebAssembly f32/f64 floating-point arithmetic instructions.",
        });
    }
    return fps;
}
function parseMemOffset(immediates) {
    for (const imm of immediates) {
        if (typeof imm === "string" && imm.startsWith("offset=")) {
            return Number(imm.slice(7)) || 0;
        }
    }
    return 0;
}
function coerceExpr(expr, type) {
    if (type === "i64")
        return `BigInt.asIntN(64, (${expr}))`;
    if (type === "f32")
        return `Math.fround(${expr})`;
    if (type === "f64")
        return `Number(${expr})`;
    return `((${expr}) | 0)`;
}
function defaultZeroForType(type) {
    if (type === "i64")
        return "0n";
    return "0";
}
function parseBlockResultType(blkType, moduleInfo) {
    if (!blkType || blkType === "void")
        return undefined;
    if (blkType === "i32" ||
        blkType === "i64" ||
        blkType === "f32" ||
        blkType === "f64" ||
        blkType === "v128" ||
        blkType === "funcref" ||
        blkType === "externref") {
        return blkType;
    }
    const m = /^type\[(\d+)\]/.exec(blkType);
    if (m) {
        const idx = Number(m[1]);
        const ft = moduleInfo?.types[idx];
        if (ft)
            return ft.results[0];
        const arrow = /->\(([^)]+)\)$/.exec(blkType);
        if (arrow && arrow[1] && arrow[1] !== "void") {
            const first = arrow[1].split(",")[0];
            if (first === "i32" || first === "i64" || first === "f32" || first === "f64")
                return first;
        }
    }
    return undefined;
}
const JS_RESERVED_OR_UNSAFE = new Set([
    "break", "case", "catch", "class", "const", "continue", "debugger", "default",
    "delete", "do", "else", "enum", "export", "extends", "false", "finally", "for",
    "function", "if", "import", "in", "instanceof", "let", "new", "null", "return",
    "super", "switch", "this", "throw", "true", "try", "typeof", "var", "void",
    "while", "with", "yield", "await", "implements", "interface", "package", "private",
    "protected", "public", "static", "arguments", "eval", "constructor", "prototype",
    "__proto__", "toString", "valueOf", "hasOwnProperty", "window", "document",
    "globalThis", "self", "top", "parent", "frames", "location", "navigator", "fetch",
    "XMLHttpRequest", "WebSocket", "Worker", "process", "global", "require", "module",
    "exports", "Buffer", "Function", "Object", "Array", "String", "Number", "BigInt",
    "Boolean", "Symbol", "Math", "Date", "RegExp", "Error", "RangeError", "TypeError",
    "SyntaxError", "ReferenceError", "EvalError", "Promise", "Proxy", "Reflect",
    "DataView", "ArrayBuffer", "Uint8Array", "Int32Array", "WebAssembly", "JSON",
    "console", "setTimeout", "setInterval", "alert", "confirm", "prompt", "undefined",
    "NaN", "Infinity", "mem", "__dv", "rotl32", "rotr32", "ctz32", "popcnt32",
    "rotl64", "rotr64", "divS32", "divU32", "remS32", "remU32", "divS64",
    "truncF64S", "truncF32S",
]);
export function isSafeJsIdent(name) {
    return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name) && !JS_RESERVED_OR_UNSAFE.has(name);
}
export function sanitizeJsIdent(name, fallback) {
    if (name && isSafeJsIdent(name))
        return name;
    return fallback;
}
function sanitizeCommentText(raw) {
    return raw.replace(/\*\//g, "* /").replace(/[\r\n]+/g, " ");
}
function formatFloatConst(val) {
    if (Object.is(val, -0))
        return "-0";
    if (Number.isNaN(val))
        return "NaN";
    if (val === Infinity)
        return "Infinity";
    if (val === -Infinity)
        return "-Infinity";
    return String(val);
}
function formatGlobalInit(g) {
    if (!g)
        return "0";
    if (g.valType === "i64") {
        if (typeof g.initValue === "string" && g.initValue.endsWith("n"))
            return g.initValue;
        return `${BigInt(typeof g.initValue === "number" ? g.initValue : 0)}n`;
    }
    if (g.valType === "f32")
        return `Math.fround(${formatFloatConst(Number(g.initValue ?? 0))})`;
    if (g.valType === "f64")
        return formatFloatConst(Number(g.initValue ?? 0));
    return String((typeof g.initValue === "number" ? g.initValue : 0) | 0);
}
function fnUsesMemory(fn) {
    return fn.instructions.some((ins) => ins.mnemonic.includes(".load") || ins.mnemonic.includes(".store") || ins.mnemonic.startsWith("memory."));
}
function computeTransitiveMemoryUsage(moduleInfo, rootFn) {
    const memUsers = new Set();
    if (!moduleInfo) {
        if (rootFn && fnUsesMemory(rootFn))
            memUsers.add(rootFn.index);
        return memUsers;
    }
    const callsByFn = new Map();
    for (const f of moduleInfo.functions) {
        if (fnUsesMemory(f))
            memUsers.add(f.index);
        const calls = [];
        for (const ins of f.instructions) {
            if (ins.mnemonic === "call") {
                calls.push(Number(ins.immediates[0] ?? 0));
            }
        }
        callsByFn.set(f.index, calls);
    }
    let changed = true;
    while (changed) {
        changed = false;
        for (const [fnIdx, calls] of callsByFn) {
            if (memUsers.has(fnIdx))
                continue;
            if (calls.some((c) => memUsers.has(c))) {
                memUsers.add(fnIdx);
                changed = true;
            }
        }
    }
    return memUsers;
}
function liftFunctionBodyCore(fn, moduleInfo, transitiveMemUsers) {
    const paramCount = fn.signature.params.length;
    const localTypes = [...fn.signature.params, ...fn.locals];
    const localNames = [];
    for (let i = 0; i < paramCount; i++)
        localNames.push(`p${i}`);
    for (let i = 0; i < fn.locals.length; i++)
        localNames.push(`l${paramCount + i}`);
    let usesMemory = transitiveMemUsers.has(fn.index) || fnUsesMemory(fn);
    const resultType = fn.signature.results[0];
    const stack = [];
    const frames = [{ kind: "func", labelName: "fn_root", entryStackHeight: 0, resultType }];
    const lines = [];
    let indent = 1;
    let blockSeq = 1;
    let tmpSeq = 1;
    let needsRotl32 = false;
    let needsRotr32 = false;
    let needsCtz32 = false;
    let needsPopcnt32 = false;
    let needsRotl64 = false;
    let needsRotr64 = false;
    let needsDivS32 = false;
    let needsDivU32 = false;
    let needsRemS32 = false;
    let needsRemU32 = false;
    let needsDivS64 = false;
    let needsTruncF64S = false;
    let needsTruncF32S = false;
    let needsView = false;
    const usedGlobals = new Set();
    const calledFuncIndices = new Set();
    const calledFuncNames = new Set();
    let unreachableDepth = null;
    const emit = (stmt) => {
        lines.push(`${"  ".repeat(indent)}${stmt}`);
    };
    const pop = () => stack.pop() ?? "0";
    const peek = () => stack[stack.length - 1] ?? "0";
    const push = (expr) => stack.push(expr);
    const materializeMatching = (predicate) => {
        for (let i = 0; i < stack.length; i++) {
            const expr = stack[i];
            if (predicate(expr)) {
                const tmp = `__s${tmpSeq++}`;
                emit(`const ${tmp} = ${expr};`);
                stack[i] = tmp;
            }
        }
    };
    const materializeVar = (varName) => {
        const re = new RegExp(`\\b${varName}\\b`);
        materializeMatching((e) => re.test(e));
    };
    const hasCallExpr = (e) => {
        for (const name of calledFuncNames) {
            if (e.includes(`${name}(`))
                return true;
        }
        return false;
    };
    const materializeCalls = () => {
        if (calledFuncNames.size > 0) {
            materializeMatching(hasCallExpr);
        }
    };
    const materializeMem = () => {
        materializeMatching((e) => e.includes("mem[") || e.includes("__dv.") || hasCallExpr(e));
    };
    const materializeMutables = () => {
        materializeMatching((e) => /\b(p\d+|l\d+|__g\d+)\b/.test(e) ||
            e.includes("mem[") ||
            e.includes("__dv.") ||
            hasCallExpr(e));
    };
    const mayTrapOrHaveSideEffect = (expr) => {
        if (/\b(divS32|divU32|remS32|remU32|divS64|truncF64S|truncF32S)\s*\(/.test(expr) ||
            expr.includes("__dv.") ||
            expr.includes("mem[") ||
            expr.includes("mem.copyWithin") ||
            expr.includes("mem.fill")) {
            return true;
        }
        return hasCallExpr(expr);
    };
    // Coerce incoming JS parameters to exact WASM value-type semantics
    for (let i = 0; i < paramCount; i++) {
        const t = localTypes[i] ?? "i32";
        if (t === "i64")
            emit(`p${i} = BigInt.asIntN(64, BigInt(p${i}));`);
        else if (t === "f32")
            emit(`p${i} = Math.fround(p${i});`);
        else if (t === "f64")
            emit(`p${i} = Number(p${i});`);
        else
            emit(`p${i} = p${i} | 0;`);
    }
    for (let i = 0; i < fn.locals.length; i++) {
        const t = fn.locals[i] ?? "i32";
        emit(`let l${paramCount + i} = ${defaultZeroForType(t)};`);
    }
    const getLocal = (idx) => localNames[idx] ?? `l${idx}`;
    const getLocalType = (idx) => localTypes[idx] ?? "i32";
    const formatBranchAction = (depth, valExpr) => {
        const target = frames[frames.length - 1 - depth];
        if (!target)
            return "";
        if (target.kind === "loop")
            return `continue ${target.labelName};`;
        if (target.kind === "func") {
            return fn.signature.results.length > 0
                ? `return ${coerceExpr(valExpr ?? "0", resultType)};`
                : "return;";
        }
        if (target.resultVar) {
            return `{ ${target.resultVar} = ${coerceExpr(valExpr ?? "0", target.resultType)}; break ${target.labelName}; }`;
        }
        return `break ${target.labelName};`;
    };
    for (let idx = 0; idx < fn.instructions.length; idx++) {
        const ins = fn.instructions[idx];
        const m = ins.mnemonic;
        if (unreachableDepth !== null) {
            if (m === "block" || m === "loop" || m === "if") {
                frames.push({ kind: m, labelName: "dead", entryStackHeight: stack.length, dead: true });
                continue;
            }
            if (m === "else") {
                const top = frames[frames.length - 1];
                if (top && !top.dead && frames.length === unreachableDepth) {
                    unreachableDepth = null;
                    stack.length = top.entryStackHeight;
                    indent = Math.max(1, indent - 1);
                    emit("} else {");
                    indent += 1;
                }
                continue;
            }
            if (m === "end") {
                if (frames.length === 1)
                    break;
                const closed = frames.pop();
                if (closed.dead)
                    continue;
                if (frames.length + 1 === unreachableDepth) {
                    unreachableDepth = null;
                    stack.length = closed.entryStackHeight;
                    indent = Math.max(1, indent - 1);
                    emit("}");
                    if (closed.resultVar)
                        push(closed.resultVar);
                }
                continue;
            }
            continue;
        }
        if (m === "end" && frames.length === 1) {
            break;
        }
        switch (m) {
            case "nop":
                break;
            case "unreachable":
                emit('throw new Error("wasm unreachable");');
                unreachableDepth = frames.length;
                break;
            case "i32.const":
                push(String(ins.immediates[0] | 0));
                break;
            case "i64.const":
                push(String(ins.immediates[0] ?? "0n"));
                break;
            case "f32.const":
                push(`Math.fround(${formatFloatConst(Number(ins.immediates[0] ?? 0))})`);
                break;
            case "f64.const":
                push(formatFloatConst(Number(ins.immediates[0] ?? 0)));
                break;
            case "local.get":
                push(getLocal(Number(ins.immediates[0] ?? 0)));
                break;
            case "local.set": {
                const lIdx = Number(ins.immediates[0] ?? 0);
                const name = getLocal(lIdx);
                const val = pop();
                materializeVar(name);
                emit(`${name} = ${coerceExpr(val, getLocalType(lIdx))};`);
                break;
            }
            case "local.tee": {
                const lIdx = Number(ins.immediates[0] ?? 0);
                const name = getLocal(lIdx);
                const val = pop();
                materializeVar(name);
                emit(`${name} = ${coerceExpr(val, getLocalType(lIdx))};`);
                push(name);
                break;
            }
            case "global.get": {
                const gIdx = Number(ins.immediates[0] ?? 0);
                usedGlobals.add(gIdx);
                push(`__g${gIdx}`);
                break;
            }
            case "global.set": {
                const gIdx = Number(ins.immediates[0] ?? 0);
                usedGlobals.add(gIdx);
                const name = `__g${gIdx}`;
                const val = pop();
                materializeCalls();
                materializeVar(name);
                const gInfo = moduleInfo?.globals.find((g) => g.index === gIdx);
                emit(`${name} = ${coerceExpr(val, gInfo?.valType ?? "i32")};`);
                break;
            }
            case "call": {
                const calleeIdx = Number(ins.immediates[0] ?? 0);
                calledFuncIndices.add(calleeIdx);
                const callee = moduleInfo?.functions.find((f) => f.index === calleeIdx);
                const pCount = callee ? callee.signature.params.length : 0;
                const callArgs = [];
                for (let k = 0; k < pCount; k++)
                    callArgs.unshift(pop());
                materializeMem();
                materializeMatching((e) => /\b__g\d+\b/.test(e));
                const calleeName = sanitizeJsIdent(callee?.exportName, `func_${calleeIdx}`);
                if (callee?.exportName && callee.exportName !== calleeName) {
                    emit(`// raw WASM callee export: ${sanitizeCommentText(callee.exportName)}`);
                }
                calledFuncNames.add(calleeName);
                if (transitiveMemUsers.has(calleeIdx) || (callee && fnUsesMemory(callee))) {
                    usesMemory = true;
                    callArgs.push("mem");
                }
                const callExpr = `${calleeName}(${callArgs.join(", ")})`;
                if (!callee || callee.signature.results.length > 0) {
                    push(callExpr);
                }
                else {
                    emit(`${callExpr};`);
                }
                break;
            }
            case "drop": {
                const dropped = pop();
                if (mayTrapOrHaveSideEffect(dropped)) {
                    emit(`${dropped};`);
                }
                break;
            }
            case "select": {
                const cond = pop();
                const b = pop();
                const a = pop();
                push(`((${cond}) !== 0 ? (${a}) : (${b}))`);
                break;
            }
            // Linear memory loads & stores (backed by `mem: Uint8Array` + lazy DataView)
            case "i32.load8_u": {
                const off = parseMemOffset(ins.immediates);
                const addr = pop();
                const expr = off ? `((${addr}) >>> 0) + ${off}` : `(${addr}) >>> 0`;
                push(`(mem[${expr}] | 0)`);
                break;
            }
            case "i32.load8_s": {
                const off = parseMemOffset(ins.immediates);
                const addr = pop();
                const expr = off ? `((${addr}) >>> 0) + ${off}` : `(${addr}) >>> 0`;
                push(`((mem[${expr}] << 24) >> 24)`);
                break;
            }
            case "i32.load16_u": {
                needsView = true;
                const off = parseMemOffset(ins.immediates);
                const addr = pop();
                const expr = off ? `((${addr}) >>> 0) + ${off}` : `(${addr}) >>> 0`;
                push(`__dv.getUint16(${expr}, true)`);
                break;
            }
            case "i32.load16_s": {
                needsView = true;
                const off = parseMemOffset(ins.immediates);
                const addr = pop();
                const expr = off ? `((${addr}) >>> 0) + ${off}` : `(${addr}) >>> 0`;
                push(`__dv.getInt16(${expr}, true)`);
                break;
            }
            case "i32.load": {
                needsView = true;
                const off = parseMemOffset(ins.immediates);
                const addr = pop();
                const expr = off ? `((${addr}) >>> 0) + ${off}` : `(${addr}) >>> 0`;
                push(`__dv.getInt32(${expr}, true)`);
                break;
            }
            case "i32.store8": {
                const off = parseMemOffset(ins.immediates);
                const val = pop();
                const addr = pop();
                materializeMem();
                const expr = off ? `((${addr}) >>> 0) + ${off}` : `(${addr}) >>> 0`;
                emit(`mem[${expr}] = (${val}) & 0xff;`);
                break;
            }
            case "i32.store16": {
                needsView = true;
                const off = parseMemOffset(ins.immediates);
                const val = pop();
                const addr = pop();
                materializeMem();
                const expr = off ? `((${addr}) >>> 0) + ${off}` : `(${addr}) >>> 0`;
                emit(`__dv.setUint16(${expr}, (${val}) & 0xffff, true);`);
                break;
            }
            case "i32.store": {
                needsView = true;
                const off = parseMemOffset(ins.immediates);
                const val = pop();
                const addr = pop();
                materializeMem();
                const expr = off ? `((${addr}) >>> 0) + ${off}` : `(${addr}) >>> 0`;
                emit(`__dv.setInt32(${expr}, (${val}) | 0, true);`);
                break;
            }
            case "memory.copy": {
                const n = pop();
                const src = pop();
                const dst = pop();
                materializeMem();
                const tDst = `__mc_d${tmpSeq++}`;
                const tSrc = `__mc_s${tmpSeq++}`;
                const tLen = `__mc_n${tmpSeq++}`;
                emit(`const ${tDst} = (${dst}) >>> 0;`);
                emit(`const ${tSrc} = (${src}) >>> 0;`);
                emit(`const ${tLen} = (${n}) >>> 0;`);
                emit(`if (${tDst} + ${tLen} > mem.length || ${tSrc} + ${tLen} > mem.length) throw new RangeError("memory access out of bounds");`);
                emit(`mem.copyWithin(${tDst}, ${tSrc}, ${tSrc} + ${tLen});`);
                break;
            }
            case "memory.fill": {
                const n = pop();
                const val = pop();
                const dst = pop();
                materializeMem();
                const tDst = `__mf_d${tmpSeq++}`;
                const tVal = `__mf_v${tmpSeq++}`;
                const tLen = `__mf_n${tmpSeq++}`;
                emit(`const ${tDst} = (${dst}) >>> 0;`);
                emit(`const ${tVal} = (${val}) & 0xff;`);
                emit(`const ${tLen} = (${n}) >>> 0;`);
                emit(`if (${tDst} + ${tLen} > mem.length) throw new RangeError("memory access out of bounds");`);
                emit(`mem.fill(${tVal}, ${tDst}, ${tDst} + ${tLen});`);
                break;
            }
            // i32 comparisons & arithmetic
            case "i32.eqz":
                push(`(((${pop()}) === 0) ? 1 : 0)`);
                break;
            case "i32.eq": {
                const b = pop();
                const a = pop();
                push(`(((${a}) === (${b})) ? 1 : 0)`);
                break;
            }
            case "i32.ne": {
                const b = pop();
                const a = pop();
                push(`(((${a}) !== (${b})) ? 1 : 0)`);
                break;
            }
            case "i32.lt_s": {
                const b = pop();
                const a = pop();
                push(`((((${a}) | 0) < ((${b}) | 0)) ? 1 : 0)`);
                break;
            }
            case "i32.lt_u": {
                const b = pop();
                const a = pop();
                push(`((((${a}) >>> 0) < ((${b}) >>> 0)) ? 1 : 0)`);
                break;
            }
            case "i32.gt_s": {
                const b = pop();
                const a = pop();
                push(`((((${a}) | 0) > ((${b}) | 0)) ? 1 : 0)`);
                break;
            }
            case "i32.gt_u": {
                const b = pop();
                const a = pop();
                push(`((((${a}) >>> 0) > ((${b}) >>> 0)) ? 1 : 0)`);
                break;
            }
            case "i32.le_s": {
                const b = pop();
                const a = pop();
                push(`((((${a}) | 0) <= ((${b}) | 0)) ? 1 : 0)`);
                break;
            }
            case "i32.le_u": {
                const b = pop();
                const a = pop();
                push(`((((${a}) >>> 0) <= ((${b}) >>> 0)) ? 1 : 0)`);
                break;
            }
            case "i32.ge_s": {
                const b = pop();
                const a = pop();
                push(`((((${a}) | 0) >= ((${b}) | 0)) ? 1 : 0)`);
                break;
            }
            case "i32.ge_u": {
                const b = pop();
                const a = pop();
                push(`((((${a}) >>> 0) >= ((${b}) >>> 0)) ? 1 : 0)`);
                break;
            }
            case "i32.add": {
                const b = pop();
                const a = pop();
                push(`(((${a}) + (${b})) | 0)`);
                break;
            }
            case "i32.sub": {
                const b = pop();
                const a = pop();
                push(`(((${a}) - (${b})) | 0)`);
                break;
            }
            case "i32.mul": {
                const b = pop();
                const a = pop();
                push(`Math.imul(${a}, ${b})`);
                break;
            }
            case "i32.div_s": {
                needsDivS32 = true;
                const b = pop();
                const a = pop();
                push(`divS32(${a}, ${b})`);
                break;
            }
            case "i32.div_u": {
                needsDivU32 = true;
                const b = pop();
                const a = pop();
                push(`divU32(${a}, ${b})`);
                break;
            }
            case "i32.rem_s": {
                needsRemS32 = true;
                const b = pop();
                const a = pop();
                push(`remS32(${a}, ${b})`);
                break;
            }
            case "i32.rem_u": {
                needsRemU32 = true;
                const b = pop();
                const a = pop();
                push(`remU32(${a}, ${b})`);
                break;
            }
            case "i32.and": {
                const b = pop();
                const a = pop();
                push(`((${a}) & (${b}))`);
                break;
            }
            case "i32.or": {
                const b = pop();
                const a = pop();
                push(`((${a}) | (${b}))`);
                break;
            }
            case "i32.xor": {
                const b = pop();
                const a = pop();
                push(`((${a}) ^ (${b}))`);
                break;
            }
            case "i32.shl": {
                const b = pop();
                const a = pop();
                push(`((${a}) << (${b}))`);
                break;
            }
            case "i32.shr_s": {
                const b = pop();
                const a = pop();
                push(`((${a}) >> (${b}))`);
                break;
            }
            case "i32.shr_u": {
                const b = pop();
                const a = pop();
                push(`(((${a}) >>> (${b})) | 0)`);
                break;
            }
            case "i32.rotl": {
                needsRotl32 = true;
                const b = pop();
                const a = pop();
                push(`rotl32(${a}, ${b})`);
                break;
            }
            case "i32.rotr": {
                needsRotr32 = true;
                const b = pop();
                const a = pop();
                push(`rotr32(${a}, ${b})`);
                break;
            }
            case "i32.clz":
                push(`Math.clz32(${pop()})`);
                break;
            case "i32.ctz":
                needsCtz32 = true;
                push(`ctz32(${pop()})`);
                break;
            case "i32.popcnt":
                needsPopcnt32 = true;
                push(`popcnt32(${pop()})`);
                break;
            case "i32.extend8_s":
                push(`(((${pop()}) << 24) >> 24)`);
                break;
            case "i32.extend16_s":
                push(`(((${pop()}) << 16) >> 16)`);
                break;
            // i64 comparisons & arithmetic (exact BigInt 64-bit two's-complement)
            case "i64.eqz":
                push(`(((${pop()}) === 0n) ? 1 : 0)`);
                break;
            case "i64.eq": {
                const b = pop();
                const a = pop();
                push(`(((${a}) === (${b})) ? 1 : 0)`);
                break;
            }
            case "i64.ne": {
                const b = pop();
                const a = pop();
                push(`(((${a}) !== (${b})) ? 1 : 0)`);
                break;
            }
            case "i64.lt_s": {
                const b = pop();
                const a = pop();
                push(`(((${a}) < (${b})) ? 1 : 0)`);
                break;
            }
            case "i64.lt_u": {
                const b = pop();
                const a = pop();
                push(`((BigInt.asUintN(64, ${a}) < BigInt.asUintN(64, ${b})) ? 1 : 0)`);
                break;
            }
            case "i64.gt_s": {
                const b = pop();
                const a = pop();
                push(`(((${a}) > (${b})) ? 1 : 0)`);
                break;
            }
            case "i64.gt_u": {
                const b = pop();
                const a = pop();
                push(`((BigInt.asUintN(64, ${a}) > BigInt.asUintN(64, ${b})) ? 1 : 0)`);
                break;
            }
            case "i64.le_s": {
                const b = pop();
                const a = pop();
                push(`(((${a}) <= (${b})) ? 1 : 0)`);
                break;
            }
            case "i64.le_u": {
                const b = pop();
                const a = pop();
                push(`((BigInt.asUintN(64, ${a}) <= BigInt.asUintN(64, ${b})) ? 1 : 0)`);
                break;
            }
            case "i64.ge_s": {
                const b = pop();
                const a = pop();
                push(`(((${a}) >= (${b})) ? 1 : 0)`);
                break;
            }
            case "i64.ge_u": {
                const b = pop();
                const a = pop();
                push(`((BigInt.asUintN(64, ${a}) >= BigInt.asUintN(64, ${b})) ? 1 : 0)`);
                break;
            }
            case "i64.add": {
                const b = pop();
                const a = pop();
                push(`BigInt.asIntN(64, (${a}) + (${b}))`);
                break;
            }
            case "i64.sub": {
                const b = pop();
                const a = pop();
                push(`BigInt.asIntN(64, (${a}) - (${b}))`);
                break;
            }
            case "i64.mul": {
                const b = pop();
                const a = pop();
                push(`BigInt.asIntN(64, (${a}) * (${b}))`);
                break;
            }
            case "i64.div_s": {
                needsDivS64 = true;
                const b = pop();
                const a = pop();
                push(`divS64(${a}, ${b})`);
                break;
            }
            case "i64.div_u": {
                const b = pop();
                const a = pop();
                push(`BigInt.asIntN(64, BigInt.asUintN(64, ${a}) / BigInt.asUintN(64, ${b}))`);
                break;
            }
            case "i64.rem_s": {
                const b = pop();
                const a = pop();
                push(`BigInt.asIntN(64, (${a}) % (${b}))`);
                break;
            }
            case "i64.rem_u": {
                const b = pop();
                const a = pop();
                push(`BigInt.asIntN(64, BigInt.asUintN(64, ${a}) % BigInt.asUintN(64, ${b}))`);
                break;
            }
            case "i64.and": {
                const b = pop();
                const a = pop();
                push(`BigInt.asIntN(64, (${a}) & (${b}))`);
                break;
            }
            case "i64.or": {
                const b = pop();
                const a = pop();
                push(`BigInt.asIntN(64, (${a}) | (${b}))`);
                break;
            }
            case "i64.xor": {
                const b = pop();
                const a = pop();
                push(`BigInt.asIntN(64, (${a}) ^ (${b}))`);
                break;
            }
            case "i64.shl": {
                const b = pop();
                const a = pop();
                push(`BigInt.asIntN(64, (${a}) << ((${b}) & 63n))`);
                break;
            }
            case "i64.shr_s": {
                const b = pop();
                const a = pop();
                push(`BigInt.asIntN(64, (${a}) >> ((${b}) & 63n))`);
                break;
            }
            case "i64.shr_u": {
                const b = pop();
                const a = pop();
                push(`BigInt.asIntN(64, BigInt.asUintN(64, ${a}) >> ((${b}) & 63n))`);
                break;
            }
            case "i64.rotl": {
                needsRotl64 = true;
                const b = pop();
                const a = pop();
                push(`rotl64(${a}, ${b})`);
                break;
            }
            case "i64.rotr": {
                needsRotr64 = true;
                const b = pop();
                const a = pop();
                push(`rotr64(${a}, ${b})`);
                break;
            }
            case "i64.extend8_s":
                push(`BigInt.asIntN(8, ${pop()})`);
                break;
            case "i64.extend16_s":
                push(`BigInt.asIntN(16, ${pop()})`);
                break;
            case "i64.extend32_s":
                push(`BigInt.asIntN(32, ${pop()})`);
                break;
            // f64 / f32 numeric
            case "f64.add": {
                const b = pop();
                const a = pop();
                push(`((${a}) + (${b}))`);
                break;
            }
            case "f64.sub": {
                const b = pop();
                const a = pop();
                push(`((${a}) - (${b}))`);
                break;
            }
            case "f64.mul": {
                const b = pop();
                const a = pop();
                push(`((${a}) * (${b}))`);
                break;
            }
            case "f64.div": {
                const b = pop();
                const a = pop();
                push(`((${a}) / (${b}))`);
                break;
            }
            case "f64.abs":
                push(`Math.abs(${pop()})`);
                break;
            case "f64.neg":
                push(`(-(${pop()}))`);
                break;
            case "f64.sqrt":
                push(`Math.sqrt(${pop()})`);
                break;
            case "f64.eq": {
                const b = pop();
                const a = pop();
                push(`(((${a}) === (${b})) ? 1 : 0)`);
                break;
            }
            case "f64.ne": {
                const b = pop();
                const a = pop();
                push(`(((${a}) !== (${b})) ? 1 : 0)`);
                break;
            }
            case "f64.lt": {
                const b = pop();
                const a = pop();
                push(`(((${a}) < (${b})) ? 1 : 0)`);
                break;
            }
            case "f64.gt": {
                const b = pop();
                const a = pop();
                push(`(((${a}) > (${b})) ? 1 : 0)`);
                break;
            }
            case "f64.le": {
                const b = pop();
                const a = pop();
                push(`(((${a}) <= (${b})) ? 1 : 0)`);
                break;
            }
            case "f64.ge": {
                const b = pop();
                const a = pop();
                push(`(((${a}) >= (${b})) ? 1 : 0)`);
                break;
            }
            case "f32.add": {
                const b = pop();
                const a = pop();
                push(`Math.fround((${a}) + (${b}))`);
                break;
            }
            case "f32.sub": {
                const b = pop();
                const a = pop();
                push(`Math.fround((${a}) - (${b}))`);
                break;
            }
            case "f32.mul": {
                const b = pop();
                const a = pop();
                push(`Math.fround((${a}) * (${b}))`);
                break;
            }
            case "f32.div": {
                const b = pop();
                const a = pop();
                push(`Math.fround((${a}) / (${b}))`);
                break;
            }
            // Conversions
            case "i32.wrap_i64":
                push(`Number(BigInt.asIntN(32, ${pop()}))`);
                break;
            case "i64.extend_i32_s":
                push(`BigInt((${pop()}) | 0)`);
                break;
            case "i64.extend_i32_u":
                push(`BigInt((${pop()}) >>> 0)`);
                break;
            case "f64.convert_i32_s":
                push(`Number((${pop()}) | 0)`);
                break;
            case "f64.convert_i32_u":
                push(`Number((${pop()}) >>> 0)`);
                break;
            case "i32.trunc_f64_s":
                needsTruncF64S = true;
                push(`truncF64S(${pop()})`);
                break;
            case "i32.trunc_f32_s":
                needsTruncF32S = true;
                push(`truncF32S(${pop()})`);
                break;
            // Structured control flow
            case "block": {
                materializeMutables();
                const label = `blk_${blockSeq++}`;
                const rType = parseBlockResultType(ins.immediates[0], moduleInfo);
                const resultVar = rType ? `r_${tmpSeq++}` : undefined;
                if (resultVar)
                    emit(`let ${resultVar} = ${defaultZeroForType(rType)};`);
                emit(`${label}: {`);
                indent += 1;
                frames.push({
                    kind: "block",
                    labelName: label,
                    entryStackHeight: stack.length,
                    resultVar,
                    resultType: rType,
                });
                break;
            }
            case "loop": {
                materializeMutables();
                const label = `loop_${blockSeq++}`;
                const rType = parseBlockResultType(ins.immediates[0], moduleInfo);
                const resultVar = rType ? `r_${tmpSeq++}` : undefined;
                if (resultVar)
                    emit(`let ${resultVar} = ${defaultZeroForType(rType)};`);
                emit(`${label}: while (true) {`);
                indent += 1;
                frames.push({
                    kind: "loop",
                    labelName: label,
                    entryStackHeight: stack.length,
                    resultVar,
                    resultType: rType,
                });
                break;
            }
            case "if": {
                const cond = pop();
                materializeMutables();
                const label = `if_${blockSeq++}`;
                const rType = parseBlockResultType(ins.immediates[0], moduleInfo);
                const resultVar = rType ? `r_${tmpSeq++}` : undefined;
                if (resultVar)
                    emit(`let ${resultVar} = ${defaultZeroForType(rType)};`);
                emit(`${label}: if ((${cond}) !== 0) {`);
                indent += 1;
                frames.push({
                    kind: "if",
                    labelName: label,
                    entryStackHeight: stack.length,
                    resultVar,
                    resultType: rType,
                });
                break;
            }
            case "else": {
                const top = frames[frames.length - 1];
                if (top) {
                    if (top.resultVar && stack.length > top.entryStackHeight) {
                        emit(`${top.resultVar} = ${coerceExpr(pop(), top.resultType)};`);
                    }
                    stack.length = top.entryStackHeight;
                }
                indent = Math.max(1, indent - 1);
                emit("} else {");
                indent += 1;
                break;
            }
            case "end": {
                const top = frames.pop();
                if (top) {
                    if (top.resultVar && stack.length > top.entryStackHeight) {
                        emit(`${top.resultVar} = ${coerceExpr(pop(), top.resultType)};`);
                    }
                    stack.length = top.entryStackHeight;
                }
                if (top?.kind === "loop") {
                    emit("break;");
                }
                indent = Math.max(1, indent - 1);
                emit("}");
                if (top?.resultVar) {
                    push(top.resultVar);
                }
                break;
            }
            case "br": {
                const depth = Number(ins.immediates[0] ?? 0);
                const target = frames[frames.length - 1 - depth];
                if (target) {
                    const needsVal = (target.kind === "func" && fn.signature.results.length > 0) ||
                        (target.kind !== "loop" && target.resultVar !== undefined);
                    const valExpr = needsVal ? pop() : undefined;
                    emit(formatBranchAction(depth, valExpr));
                }
                unreachableDepth = frames.length;
                break;
            }
            case "br_if": {
                const depth = Number(ins.immediates[0] ?? 0);
                const cond = pop();
                const target = frames[frames.length - 1 - depth];
                if (target) {
                    const needsVal = (target.kind === "func" && fn.signature.results.length > 0) ||
                        (target.kind !== "loop" && target.resultVar !== undefined);
                    // CRITICAL: br_if PEEKS the top value without destroying it for fallthrough!
                    const valExpr = needsVal ? peek() : undefined;
                    emit(`if ((${cond}) !== 0) ${formatBranchAction(depth, valExpr)}`);
                }
                break;
            }
            case "br_table": {
                const indexExpr = pop();
                const targets = [];
                let defDepth = 0;
                for (const imm of ins.immediates) {
                    if (typeof imm === "string" && imm.startsWith("default=")) {
                        defDepth = Number(imm.slice(8)) || 0;
                    }
                    else {
                        targets.push(Number(imm) || 0);
                    }
                }
                const defTarget = frames[frames.length - 1 - defDepth];
                const needsVal = defTarget !== undefined &&
                    ((defTarget.kind === "func" && fn.signature.results.length > 0) ||
                        (defTarget.kind !== "loop" && defTarget.resultVar !== undefined));
                const valExpr = needsVal ? pop() : undefined;
                emit(`switch ((${indexExpr}) >>> 0) {`);
                indent += 1;
                for (let tIdx = 0; tIdx < targets.length; tIdx++) {
                    emit(`case ${tIdx}: ${formatBranchAction(targets[tIdx], valExpr)}`);
                }
                emit(`default: ${formatBranchAction(defDepth, valExpr)}`);
                indent = Math.max(1, indent - 1);
                emit("}");
                unreachableDepth = frames.length;
                break;
            }
            case "return": {
                if (fn.signature.results.length > 0) {
                    emit(`return ${coerceExpr(pop(), resultType)};`);
                }
                else {
                    emit("return;");
                }
                unreachableDepth = frames.length;
                break;
            }
            default:
                emit(`// unhandled opcode: ${m}`);
                break;
        }
    }
    if (unreachableDepth === null && fn.signature.results.length > 0 && stack.length > 0) {
        emit(`return ${coerceExpr(pop(), resultType)};`);
    }
    const fnName = sanitizeJsIdent(fn.exportName, `func_${fn.index}`);
    const params = localNames.slice(0, paramCount);
    const sigParams = usesMemory ? [...params, "mem"] : params;
    const viewInit = needsView ? ["  const __dv = new DataView(mem.buffer, mem.byteOffset, mem.byteLength);"] : [];
    const rawComment = fn.exportName && fn.exportName !== fnName
        ? [`// raw WASM export: ${sanitizeCommentText(fn.exportName)}`]
        : [];
    const fnCode = [
        ...rawComment,
        `function ${fnName}(${sigParams.join(", ")}) {`,
        ...viewInit,
        ...lines,
        "}",
    ].join("\n");
    return {
        fnName,
        fnCode,
        usesMemory,
        needsRotl32,
        needsRotr32,
        needsCtz32,
        needsPopcnt32,
        needsRotl64,
        needsRotr64,
        needsDivS32,
        needsDivU32,
        needsRemS32,
        needsRemU32,
        needsDivS64,
        needsTruncF64S,
        needsTruncF32S,
        usedGlobals,
        calledFuncIndices,
    };
}
/**
 * Symbolically lifts WebAssembly 1.0 stack bytecode into clean, bit-exact JavaScript/TypeScript
 * supporting `i32`, `i64` (BigInt), `f32`/`f64`, Linear Memory (`i32.load*`/`i32.store*`),
 * Section 6 globals, multi-function `call`, bit-rotations, `ctz`, sign-extension, `br_table`,
 * structured `if/else`, `block`, `loop`, `br`, `br_if`, and trap-exact division/remainder.
 */
export function liftWasmFunction(fn, moduleInfo) {
    const transitiveMemUsers = computeTransitiveMemoryUsage(moduleInfo, fn);
    const main = liftFunctionBodyCore(fn, moduleInfo, transitiveMemUsers);
    const visited = new Set([fn.index]);
    const helperFns = [];
    const queue = [...main.calledFuncIndices];
    let needsRotl32 = main.needsRotl32;
    let needsRotr32 = main.needsRotr32;
    let needsCtz32 = main.needsCtz32;
    let needsPopcnt32 = main.needsPopcnt32;
    let needsRotl64 = main.needsRotl64;
    let needsRotr64 = main.needsRotr64;
    let needsDivS32 = main.needsDivS32;
    let needsDivU32 = main.needsDivU32;
    let needsRemS32 = main.needsRemS32;
    let needsRemU32 = main.needsRemU32;
    let needsDivS64 = main.needsDivS64;
    let needsTruncF64S = main.needsTruncF64S;
    let needsTruncF32S = main.needsTruncF32S;
    const usedGlobals = new Set(main.usedGlobals);
    if (moduleInfo) {
        while (queue.length > 0) {
            const idx = queue.shift();
            if (visited.has(idx))
                continue;
            visited.add(idx);
            const callee = moduleInfo.functions.find((f) => f.index === idx);
            if (!callee)
                continue;
            const liftedCallee = liftFunctionBodyCore(callee, moduleInfo, transitiveMemUsers);
            helperFns.push(liftedCallee.fnCode);
            needsRotl32 ||= liftedCallee.needsRotl32;
            needsRotr32 ||= liftedCallee.needsRotr32;
            needsCtz32 ||= liftedCallee.needsCtz32;
            needsPopcnt32 ||= liftedCallee.needsPopcnt32;
            needsRotl64 ||= liftedCallee.needsRotl64;
            needsRotr64 ||= liftedCallee.needsRotr64;
            needsDivS32 ||= liftedCallee.needsDivS32;
            needsDivU32 ||= liftedCallee.needsDivU32;
            needsRemS32 ||= liftedCallee.needsRemS32;
            needsRemU32 ||= liftedCallee.needsRemU32;
            needsDivS64 ||= liftedCallee.needsDivS64;
            needsTruncF64S ||= liftedCallee.needsTruncF64S;
            needsTruncF32S ||= liftedCallee.needsTruncF32S;
            for (const g of liftedCallee.usedGlobals)
                usedGlobals.add(g);
            for (const c of liftedCallee.calledFuncIndices) {
                if (!visited.has(c))
                    queue.push(c);
            }
        }
    }
    const helpers = [];
    for (const gIdx of [...usedGlobals].sort((a, b) => a - b)) {
        const gInfo = moduleInfo?.globals.find((g) => g.index === gIdx);
        helpers.push(`let __g${gIdx} = ${formatGlobalInit(gInfo)};`);
    }
    if (needsRotl32) {
        helpers.push("function rotl32(v, s) { s &= 31; return ((v << s) | (v >>> (32 - s))) | 0; }");
    }
    if (needsRotr32) {
        helpers.push("function rotr32(v, s) { s &= 31; return ((v >>> s) | (v << (32 - s))) | 0; }");
    }
    if (needsCtz32) {
        helpers.push("function ctz32(v) { v |= 0; return v === 0 ? 32 : 31 - Math.clz32(v & -v); }");
    }
    if (needsRotl64) {
        helpers.push("function rotl64(v, s) { const u = BigInt.asUintN(64, v); const k = BigInt(s) & 63n; return BigInt.asIntN(64, (u << k) | (u >> (64n - k))); }");
    }
    if (needsRotr64) {
        helpers.push("function rotr64(v, s) { const u = BigInt.asUintN(64, v); const k = BigInt(s) & 63n; return BigInt.asIntN(64, (u >> k) | (u << (64n - k))); }");
    }
    if (needsPopcnt32) {
        helpers.push("function popcnt32(v) { v = v - ((v >>> 1) & 0x55555555); v = (v & 0x33333333) + ((v >>> 2) & 0x33333333); return (((v + (v >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24; }");
    }
    if (needsDivS32) {
        helpers.push('function divS32(a, b) { a |= 0; b |= 0; if (b === 0) throw new RangeError("integer divide by zero"); if (a === -2147483648 && b === -1) throw new RangeError("integer overflow"); return Math.trunc(a / b) | 0; }');
    }
    if (needsDivU32) {
        helpers.push('function divU32(a, b) { b >>>= 0; if (b === 0) throw new RangeError("integer divide by zero"); return Math.floor((a >>> 0) / b) | 0; }');
    }
    if (needsRemS32) {
        helpers.push('function remS32(a, b) { a |= 0; b |= 0; if (b === 0) throw new RangeError("integer divide by zero"); return (a % b) | 0; }');
    }
    if (needsRemU32) {
        helpers.push('function remU32(a, b) { b >>>= 0; if (b === 0) throw new RangeError("integer divide by zero"); return ((a >>> 0) % b) | 0; }');
    }
    if (needsDivS64) {
        helpers.push('function divS64(a, b) { if (b === 0n) throw new RangeError("integer divide by zero"); if (a === -9223372036854775808n && b === -1n) throw new RangeError("integer overflow"); return BigInt.asIntN(64, a / b); }');
    }
    if (needsTruncF64S) {
        helpers.push('function truncF64S(v) { v = Number(v); if (!Number.isFinite(v)) throw new RangeError("invalid conversion to integer"); const t = Math.trunc(v); if (t < -2147483648 || t > 2147483647) throw new RangeError("integer overflow"); return t | 0; }');
    }
    if (needsTruncF32S) {
        helpers.push('function truncF32S(v) { v = Math.fround(v); if (!Number.isFinite(v)) throw new RangeError("invalid conversion to integer"); const t = Math.trunc(v); if (t < -2147483648 || t > 2147483647) throw new RangeError("integer overflow"); return t | 0; }');
    }
    const fnName = main.fnName;
    const params = fn.signature.params.map((_, i) => `p${i}`);
    const resultType = fn.signature.results[0];
    const body = [...helpers, ...helperFns, main.fnCode].join("\n");
    return {
        exportName: fnName,
        params,
        paramTypes: [...fn.signature.params],
        returnType: resultType ?? "void",
        usesMemory: main.usesMemory,
        sourceCode: body,
        disassembly: formatDisassembly(fn),
        fingerprints: fingerprintWasmFunction(fn),
    };
}
