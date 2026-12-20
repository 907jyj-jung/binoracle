import { formatDisassembly } from "./wasm-decoder.js";
import type {
  AlgorithmicFingerprint,
  LiftedFunction,
  WasmFunctionBody,
  WasmValType,
} from "./types.js";

/**
 * Inspects decoded WASM instructions for known cryptographic, hashing,
 * linear-memory stream, floating-point, and control-flow signatures.
 */
export function fingerprintWasmFunction(fn: WasmFunctionBody): AlgorithmicFingerprint[] {
  const fps: AlgorithmicFingerprint[] = [];
  const consts32 = new Set<number>();
  const consts64 = new Set<string>();
  const mnemonics = new Set<string>();

  for (const ins of fn.instructions) {
    mnemonics.add(ins.mnemonic);
    if (ins.mnemonic === "i32.const" && typeof ins.immediates[0] === "number") {
      consts32.add(ins.immediates[0] | 0);
    } else if (ins.mnemonic === "i64.const" && typeof ins.immediates[0] === "string") {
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
  if (
    consts64.has("-7046029254386353131n") || // 0x9e3779b97f4a7c15
    consts64.has("-4658895280553007687n") || // 0xbf58476d1ce4e5b9
    consts64.has("-7723592293110705685n")    // 0x94d049bb133111eb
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
  if (
    mnemonics.has("loop") &&
    (mnemonics.has("i32.load8_u") || mnemonics.has("i32.load8_s")) &&
    mnemonics.has("i32.store8") &&
    mnemonics.has("i32.xor")
  ) {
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

interface ControlFrame {
  kind: "func" | "block" | "loop" | "if";
  labelName: string;
  resultVar?: string;
  resultType?: WasmValType;
}

function parseMemOffset(immediates: Array<number | string>): number {
  for (const imm of immediates) {
    if (typeof imm === "string" && imm.startsWith("offset=")) {
      return Number(imm.slice(7)) || 0;
    }
  }
  return 0;
}

function coerceExpr(expr: string, type: WasmValType | undefined): string {
  if (type === "i64") return `BigInt.asIntN(64, (${expr}))`;
  if (type === "f32") return `Math.fround(${expr})`;
  if (type === "f64") return `Number(${expr})`;
  return `((${expr}) | 0)`;
}

function defaultZeroForType(type: WasmValType | undefined): string {
  if (type === "i64") return "0n";
  return "0";
}

/**
 * Symbolically lifts WebAssembly 1.0 stack bytecode into clean, bit-exact JavaScript/TypeScript
 * supporting `i32`, `i64` (BigInt), `f32`/`f64`, Linear Memory (`i32.load*`/`i32.store*`),
 * bit-rotations, structured `if/else`, `block`, `loop`, `br`, and `br_if`.
 */
export function liftWasmFunction(fn: WasmFunctionBody): LiftedFunction {
  const paramCount = fn.signature.params.length;
  const localTypes: WasmValType[] = [...fn.signature.params, ...fn.locals];
  const localNames: string[] = [];
  for (let i = 0; i < paramCount; i++) localNames.push(`p${i}`);
  for (let i = 0; i < fn.locals.length; i++) localNames.push(`l${paramCount + i}`);

  const usesMemory = fn.instructions.some(
    (ins) => ins.mnemonic.includes(".load") || ins.mnemonic.includes(".store") || ins.mnemonic.startsWith("memory."),
  );
  const resultType = fn.signature.results[0];

  const stack: string[] = [];
  const frames: ControlFrame[] = [{ kind: "func", labelName: "fn_root", resultType }];
  const lines: string[] = [];
  let indent = 1;
  let blockSeq = 1;
  let tmpSeq = 1;
  let needsRotl32 = false;
  let needsRotr32 = false;
  let needsPopcnt32 = false;
  let needsRotl64 = false;
  let needsRotr64 = false;
  let needsView = false;

  const emit = (stmt: string) => {
    lines.push(`${"  ".repeat(indent)}${stmt}`);
  };
  const pop = (): string => stack.pop() ?? "0";
  const push = (expr: string) => stack.push(expr);

  // Coerce incoming JS parameters to exact WASM value-type semantics
  for (let i = 0; i < paramCount; i++) {
    const t = localTypes[i] ?? "i32";
    if (t === "i64") emit(`p${i} = BigInt.asIntN(64, BigInt(p${i}));`);
    else if (t === "f32") emit(`p${i} = Math.fround(p${i});`);
    else if (t === "f64") emit(`p${i} = Number(p${i});`);
    else emit(`p${i} = p${i} | 0;`);
  }
  for (let i = 0; i < fn.locals.length; i++) {
    const t = fn.locals[i] ?? "i32";
    emit(`let l${paramCount + i} = ${defaultZeroForType(t)};`);
  }

  const getLocal = (idx: number) => localNames[idx] ?? `l${idx}`;
  const getLocalType = (idx: number): WasmValType => localTypes[idx] ?? "i32";

  for (let idx = 0; idx < fn.instructions.length; idx++) {
    const ins = fn.instructions[idx]!;
    const m = ins.mnemonic;

    if (m === "end" && frames.length === 1) {
      break;
    }

    switch (m) {
      case "nop":
        break;
      case "unreachable":
        emit('throw new Error("wasm unreachable");');
        break;
      case "i32.const":
        push(String((ins.immediates[0] as number) | 0));
        break;
      case "i64.const":
        push(String(ins.immediates[0] ?? "0n"));
        break;
      case "f32.const":
        push(`Math.fround(${Number(ins.immediates[0] ?? 0)})`);
        break;
      case "f64.const":
        push(String(Number(ins.immediates[0] ?? 0)));
        break;
      case "local.get":
        push(getLocal(Number(ins.immediates[0] ?? 0)));
        break;
      case "local.set": {
        const lIdx = Number(ins.immediates[0] ?? 0);
        const val = pop();
        emit(`${getLocal(lIdx)} = ${coerceExpr(val, getLocalType(lIdx))};`);
        break;
      }
      case "local.tee": {
        const lIdx = Number(ins.immediates[0] ?? 0);
        const val = pop();
        const name = getLocal(lIdx);
        emit(`${name} = ${coerceExpr(val, getLocalType(lIdx))};`);
        push(name);
        break;
      }
      case "drop":
        pop();
        break;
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
        const expr = off ? `((${addr}) >>> 0) + ${off}` : `(${addr}) >>> 0`;
        emit(`mem[${expr}] = (${val}) & 0xff;`);
        break;
      }
      case "i32.store": {
        needsView = true;
        const off = parseMemOffset(ins.immediates);
        const val = pop();
        const addr = pop();
        const expr = off ? `((${addr}) >>> 0) + ${off}` : `(${addr}) >>> 0`;
        emit(`__dv.setInt32(${expr}, (${val}) | 0, true);`);
        break;
      }

      // i32 comparisons & arithmetic
      case "i32.eqz":
        push(`(((${pop()}) === 0) ? 1 : 0)`);
        break;
      case "i32.eq": { const b = pop(); const a = pop(); push(`(((${a}) === (${b})) ? 1 : 0)`); break; }
      case "i32.ne": { const b = pop(); const a = pop(); push(`(((${a}) !== (${b})) ? 1 : 0)`); break; }
      case "i32.lt_s": { const b = pop(); const a = pop(); push(`((((${a}) | 0) < ((${b}) | 0)) ? 1 : 0)`); break; }
      case "i32.lt_u": { const b = pop(); const a = pop(); push(`((((${a}) >>> 0) < ((${b}) >>> 0)) ? 1 : 0)`); break; }
      case "i32.gt_s": { const b = pop(); const a = pop(); push(`((((${a}) | 0) > ((${b}) | 0)) ? 1 : 0)`); break; }
      case "i32.gt_u": { const b = pop(); const a = pop(); push(`((((${a}) >>> 0) > ((${b}) >>> 0)) ? 1 : 0)`); break; }
      case "i32.le_s": { const b = pop(); const a = pop(); push(`((((${a}) | 0) <= ((${b}) | 0)) ? 1 : 0)`); break; }
      case "i32.le_u": { const b = pop(); const a = pop(); push(`((((${a}) >>> 0) <= ((${b}) >>> 0)) ? 1 : 0)`); break; }
      case "i32.ge_s": { const b = pop(); const a = pop(); push(`((((${a}) | 0) >= ((${b}) | 0)) ? 1 : 0)`); break; }
      case "i32.ge_u": { const b = pop(); const a = pop(); push(`((((${a}) >>> 0) >= ((${b}) >>> 0)) ? 1 : 0)`); break; }
      case "i32.add": { const b = pop(); const a = pop(); push(`(((${a}) + (${b})) | 0)`); break; }
      case "i32.sub": { const b = pop(); const a = pop(); push(`(((${a}) - (${b})) | 0)`); break; }
      case "i32.mul": { const b = pop(); const a = pop(); push(`Math.imul(${a}, ${b})`); break; }
      case "i32.div_s": { const b = pop(); const a = pop(); push(`(Math.trunc(((${a}) | 0) / ((${b}) | 0)) | 0)`); break; }
      case "i32.div_u": { const b = pop(); const a = pop(); push(`(Math.floor(((${a}) >>> 0) / ((${b}) >>> 0)) | 0)`); break; }
      case "i32.rem_s": { const b = pop(); const a = pop(); push(`((((${a}) | 0) % ((${b}) | 0)) | 0)`); break; }
      case "i32.rem_u": { const b = pop(); const a = pop(); push(`((((${a}) >>> 0) % ((${b}) >>> 0)) | 0)`); break; }
      case "i32.and": { const b = pop(); const a = pop(); push(`((${a}) & (${b}))`); break; }
      case "i32.or": { const b = pop(); const a = pop(); push(`((${a}) | (${b}))`); break; }
      case "i32.xor": { const b = pop(); const a = pop(); push(`((${a}) ^ (${b}))`); break; }
      case "i32.shl": { const b = pop(); const a = pop(); push(`((${a}) << (${b}))`); break; }
      case "i32.shr_s": { const b = pop(); const a = pop(); push(`((${a}) >> (${b}))`); break; }
      case "i32.shr_u": { const b = pop(); const a = pop(); push(`(((${a}) >>> (${b})) | 0)`); break; }
      case "i32.rotl": { needsRotl32 = true; const b = pop(); const a = pop(); push(`rotl32(${a}, ${b})`); break; }
      case "i32.rotr": { needsRotr32 = true; const b = pop(); const a = pop(); push(`rotr32(${a}, ${b})`); break; }
      case "i32.clz": push(`Math.clz32(${pop()})`); break;
      case "i32.popcnt": needsPopcnt32 = true; push(`popcnt32(${pop()})`); break;

      // i64 comparisons & arithmetic (exact BigInt 64-bit two's-complement)
      case "i64.eqz": push(`(((${pop()}) === 0n) ? 1 : 0)`); break;
      case "i64.eq": { const b = pop(); const a = pop(); push(`(((${a}) === (${b})) ? 1 : 0)`); break; }
      case "i64.ne": { const b = pop(); const a = pop(); push(`(((${a}) !== (${b})) ? 1 : 0)`); break; }
      case "i64.lt_s": { const b = pop(); const a = pop(); push(`(((${a}) < (${b})) ? 1 : 0)`); break; }
      case "i64.lt_u": { const b = pop(); const a = pop(); push(`((BigInt.asUintN(64, ${a}) < BigInt.asUintN(64, ${b})) ? 1 : 0)`); break; }
      case "i64.gt_s": { const b = pop(); const a = pop(); push(`(((${a}) > (${b})) ? 1 : 0)`); break; }
      case "i64.gt_u": { const b = pop(); const a = pop(); push(`((BigInt.asUintN(64, ${a}) > BigInt.asUintN(64, ${b})) ? 1 : 0)`); break; }
      case "i64.le_s": { const b = pop(); const a = pop(); push(`(((${a}) <= (${b})) ? 1 : 0)`); break; }
      case "i64.le_u": { const b = pop(); const a = pop(); push(`((BigInt.asUintN(64, ${a}) <= BigInt.asUintN(64, ${b})) ? 1 : 0)`); break; }
      case "i64.ge_s": { const b = pop(); const a = pop(); push(`(((${a}) >= (${b})) ? 1 : 0)`); break; }
      case "i64.ge_u": { const b = pop(); const a = pop(); push(`((BigInt.asUintN(64, ${a}) >= BigInt.asUintN(64, ${b})) ? 1 : 0)`); break; }
      case "i64.add": { const b = pop(); const a = pop(); push(`BigInt.asIntN(64, (${a}) + (${b}))`); break; }
      case "i64.sub": { const b = pop(); const a = pop(); push(`BigInt.asIntN(64, (${a}) - (${b}))`); break; }
      case "i64.mul": { const b = pop(); const a = pop(); push(`BigInt.asIntN(64, (${a}) * (${b}))`); break; }
      case "i64.div_s": { const b = pop(); const a = pop(); push(`BigInt.asIntN(64, (${a}) / (${b}))`); break; }
      case "i64.div_u": { const b = pop(); const a = pop(); push(`BigInt.asIntN(64, BigInt.asUintN(64, ${a}) / BigInt.asUintN(64, ${b}))`); break; }
      case "i64.rem_s": { const b = pop(); const a = pop(); push(`BigInt.asIntN(64, (${a}) % (${b}))`); break; }
      case "i64.rem_u": { const b = pop(); const a = pop(); push(`BigInt.asIntN(64, BigInt.asUintN(64, ${a}) % BigInt.asUintN(64, ${b}))`); break; }
      case "i64.and": { const b = pop(); const a = pop(); push(`BigInt.asIntN(64, (${a}) & (${b}))`); break; }
      case "i64.or": { const b = pop(); const a = pop(); push(`BigInt.asIntN(64, (${a}) | (${b}))`); break; }
      case "i64.xor": { const b = pop(); const a = pop(); push(`BigInt.asIntN(64, (${a}) ^ (${b}))`); break; }
      case "i64.shl": { const b = pop(); const a = pop(); push(`BigInt.asIntN(64, (${a}) << ((${b}) & 63n))`); break; }
      case "i64.shr_s": { const b = pop(); const a = pop(); push(`BigInt.asIntN(64, (${a}) >> ((${b}) & 63n))`); break; }
      case "i64.shr_u": { const b = pop(); const a = pop(); push(`BigInt.asIntN(64, BigInt.asUintN(64, ${a}) >> ((${b}) & 63n))`); break; }
      case "i64.rotl": { needsRotl64 = true; const b = pop(); const a = pop(); push(`rotl64(${a}, ${b})`); break; }
      case "i64.rotr": { needsRotr64 = true; const b = pop(); const a = pop(); push(`rotr64(${a}, ${b})`); break; }

      // f64 / f32 numeric
      case "f64.add": { const b = pop(); const a = pop(); push(`((${a}) + (${b}))`); break; }
      case "f64.sub": { const b = pop(); const a = pop(); push(`((${a}) - (${b}))`); break; }
      case "f64.mul": { const b = pop(); const a = pop(); push(`((${a}) * (${b}))`); break; }
      case "f64.div": { const b = pop(); const a = pop(); push(`((${a}) / (${b}))`); break; }
      case "f64.abs": push(`Math.abs(${pop()})`); break;
      case "f64.neg": push(`(-(${pop()}))`); break;
      case "f64.sqrt": push(`Math.sqrt(${pop()})`); break;
      case "f64.eq": { const b = pop(); const a = pop(); push(`(((${a}) === (${b})) ? 1 : 0)`); break; }
      case "f64.ne": { const b = pop(); const a = pop(); push(`(((${a}) !== (${b})) ? 1 : 0)`); break; }
      case "f64.lt": { const b = pop(); const a = pop(); push(`(((${a}) < (${b})) ? 1 : 0)`); break; }
      case "f64.gt": { const b = pop(); const a = pop(); push(`(((${a}) > (${b})) ? 1 : 0)`); break; }
      case "f64.le": { const b = pop(); const a = pop(); push(`(((${a}) <= (${b})) ? 1 : 0)`); break; }
      case "f64.ge": { const b = pop(); const a = pop(); push(`(((${a}) >= (${b})) ? 1 : 0)`); break; }
      case "f32.add": { const b = pop(); const a = pop(); push(`Math.fround((${a}) + (${b}))`); break; }
      case "f32.sub": { const b = pop(); const a = pop(); push(`Math.fround((${a}) - (${b}))`); break; }
      case "f32.mul": { const b = pop(); const a = pop(); push(`Math.fround((${a}) * (${b}))`); break; }
      case "f32.div": { const b = pop(); const a = pop(); push(`Math.fround((${a}) / (${b}))`); break; }

      // Conversions
      case "i32.wrap_i64": push(`Number(BigInt.asIntN(32, ${pop()}))`); break;
      case "i64.extend_i32_s": push(`BigInt((${pop()}) | 0)`); break;
      case "i64.extend_i32_u": push(`BigInt((${pop()}) >>> 0)`); break;
      case "f64.convert_i32_s": push(`Number((${pop()}) | 0)`); break;
      case "f64.convert_i32_u": push(`Number((${pop()}) >>> 0)`); break;
      case "i32.trunc_f64_s": push(`(Math.trunc(${pop()}) | 0)`); break;

      // Structured control flow
      case "block": {
        const label = `blk_${blockSeq++}`;
        const blkType = ins.immediates[0] as string;
        const hasRes = blkType !== "void";
        const rType = hasRes ? (blkType as WasmValType) : undefined;
        const resultVar = hasRes ? `r_${tmpSeq++}` : undefined;
        if (resultVar) emit(`let ${resultVar} = ${defaultZeroForType(rType)};`);
        emit(`${label}: {`);
        indent += 1;
        frames.push({ kind: "block", labelName: label, resultVar, resultType: rType });
        break;
      }
      case "loop": {
        const label = `loop_${blockSeq++}`;
        emit(`${label}: while (true) {`);
        indent += 1;
        frames.push({ kind: "loop", labelName: label });
        break;
      }
      case "if": {
        const cond = pop();
        const blkType = ins.immediates[0] as string;
        const hasRes = blkType !== "void";
        const rType = hasRes ? (blkType as WasmValType) : undefined;
        const resultVar = hasRes ? `r_${tmpSeq++}` : undefined;
        if (resultVar) emit(`let ${resultVar} = ${defaultZeroForType(rType)};`);
        emit(`if ((${cond}) !== 0) {`);
        indent += 1;
        frames.push({ kind: "if", labelName: `if_${blockSeq++}`, resultVar, resultType: rType });
        break;
      }
      case "else": {
        const top = frames[frames.length - 1];
        if (top?.resultVar && stack.length > 0) {
          emit(`${top.resultVar} = ${coerceExpr(pop(), top.resultType)};`);
        }
        indent = Math.max(1, indent - 1);
        emit("} else {");
        indent += 1;
        break;
      }
      case "end": {
        const top = frames.pop();
        if (top?.resultVar && stack.length > 0) {
          emit(`${top.resultVar} = ${coerceExpr(pop(), top.resultType)};`);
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
          if (target.kind === "loop") emit(`continue ${target.labelName};`);
          else if (target.kind === "func") emit(`return ${coerceExpr(pop(), resultType)};`);
          else emit(`break ${target.labelName};`);
        }
        break;
      }
      case "br_if": {
        const depth = Number(ins.immediates[0] ?? 0);
        const cond = pop();
        const target = frames[frames.length - 1 - depth];
        if (target) {
          if (target.kind === "loop") emit(`if ((${cond}) !== 0) continue ${target.labelName};`);
          else if (target.kind === "func") emit(`if ((${cond}) !== 0) return ${coerceExpr(pop(), resultType)};`);
          else emit(`if ((${cond}) !== 0) break ${target.labelName};`);
        }
        break;
      }
      case "return": {
        if (fn.signature.results.length > 0) {
          emit(`return ${coerceExpr(pop(), resultType)};`);
        } else {
          emit("return;");
        }
        break;
      }
      default:
        emit(`// unhandled opcode: ${m}`);
        break;
    }
  }

  if (fn.signature.results.length > 0 && stack.length > 0) {
    emit(`return ${coerceExpr(pop(), resultType)};`);
  }

  const helpers: string[] = [];
  if (needsRotl32) {
    helpers.push("function rotl32(v, s) { s &= 31; return ((v << s) | (v >>> (32 - s))) | 0; }");
  }
  if (needsRotr32) {
    helpers.push("function rotr32(v, s) { s &= 31; return ((v >>> s) | (v << (32 - s))) | 0; }");
  }
  if (needsRotl64) {
    helpers.push("function rotl64(v, s) { const u = BigInt.asUintN(64, v); const k = BigInt(s) & 63n; return BigInt.asIntN(64, (u << k) | (u >> (64n - k))); }");
  }
  if (needsRotr64) {
    helpers.push("function rotr64(v, s) { const u = BigInt.asUintN(64, v); const k = BigInt(s) & 63n; return BigInt.asIntN(64, (u >> k) | (u << (64n - k))); }");
  }
  if (needsPopcnt32) {
    helpers.push(
      "function popcnt32(v) { v = v - ((v >>> 1) & 0x55555555); v = (v & 0x33333333) + ((v >>> 2) & 0x33333333); return (((v + (v >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24; }",
    );
  }

  const fnName = fn.exportName || `func_${fn.index}`;
  const params = localNames.slice(0, paramCount);
  const sigParams = usesMemory ? [...params, "mem"] : params;
  const viewInit = needsView ? ["  const __dv = new DataView(mem.buffer, mem.byteOffset, mem.byteLength);"] : [];
  const body = [
    ...helpers,
    `function ${fnName}(${sigParams.join(", ")}) {`,
    ...viewInit,
    ...lines,
    "}",
  ].join("\n");

  return {
    exportName: fnName,
    params,
    paramTypes: [...fn.signature.params],
    returnType: resultType ?? "void",
    usesMemory,
    sourceCode: body,
    disassembly: formatDisassembly(fn),
    fingerprints: fingerprintWasmFunction(fn),
  };
}
