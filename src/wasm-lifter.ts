import { formatDisassembly } from "./wasm-decoder.js";
import type {
  AlgorithmicFingerprint,
  LiftedFunction,
  WasmFunctionBody,
} from "./types.js";

/**
 * Inspects decoded WASM instructions for known cryptographic, hashing,
 * and algorithmic constants/control-flow signatures.
 */
export function fingerprintWasmFunction(fn: WasmFunctionBody): AlgorithmicFingerprint[] {
  const fps: AlgorithmicFingerprint[] = [];
  const consts = new Set<number>();
  const mnemonics = new Set<string>();

  for (const ins of fn.instructions) {
    mnemonics.add(ins.mnemonic);
    if (ins.mnemonic === "i32.const" && typeof ins.immediates[0] === "number") {
      consts.add(ins.immediates[0] | 0);
    }
  }

  if (consts.has(16777619) || consts.has(-2128831035)) {
    fps.push({
      algorithm: "FNV-1a 32-bit Hash",
      confidence: "high",
      evidence: "Contains canonical FNV-1a prime (0x01000193 = 16777619) or offset basis (0x811c9dc5).",
    });
  }
  if (consts.has(-862048943) || consts.has(461845907)) {
    fps.push({
      algorithm: "MurmurHash3 (32-bit)",
      confidence: "high",
      evidence: "Contains Murmur3 c1/c2 mixing constant (0xcc9e2d51 / 0x1b873593).",
    });
  }
  if ((mnemonics.has("i32.rotl") || mnemonics.has("i32.rotr")) && mnemonics.has("i32.xor") && mnemonics.has("i32.add")) {
    fps.push({
      algorithm: "ARX (Add-Rotate-XOR) Symmetric Cipher Round",
      confidence: "high",
      evidence: "Combines 32-bit bitwise rotation (rotl/rotr), XOR mixing, and modular addition.",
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

  return fps;
}

interface ControlFrame {
  kind: "func" | "block" | "loop" | "if";
  labelName: string;
  resultVar?: string;
}

/**
 * Symbolically lifts WebAssembly stack bytecode into clean, bit-exact 32-bit
 * JavaScript/TypeScript code with full support for locals, 32-bit wraparound arithmetic,
 * bit-rotations, structured `if/else`, `block`, `loop`, `br`, and `br_if`.
 */
export function liftWasmFunction(fn: WasmFunctionBody): LiftedFunction {
  const paramCount = fn.signature.params.length;
  const localNames: string[] = [];
  for (let i = 0; i < paramCount; i++) localNames.push(`p${i}`);
  for (let i = 0; i < fn.locals.length; i++) localNames.push(`l${paramCount + i}`);

  const stack: string[] = [];
  const frames: ControlFrame[] = [{ kind: "func", labelName: "fn_root" }];
  const lines: string[] = [];
  let indent = 1;
  let blockSeq = 1;
  let tmpSeq = 1;
  let needsRotl = false;
  let needsRotr = false;
  let needsPopcnt = false;

  const emit = (stmt: string) => {
    lines.push(`${"  ".repeat(indent)}${stmt}`);
  };
  const pop = (): string => stack.pop() ?? "0";
  const push = (expr: string) => stack.push(expr);

  // Coerce incoming JS parameters to signed i32 to guarantee bit-exact WASM semantics
  for (let i = 0; i < paramCount; i++) {
    emit(`p${i} = p${i} | 0;`);
  }
  for (let i = 0; i < fn.locals.length; i++) {
    emit(`let l${paramCount + i} = 0;`);
  }

  const getLocal = (idx: number) => localNames[idx] ?? `l${idx}`;

  for (let idx = 0; idx < fn.instructions.length; idx++) {
    const ins = fn.instructions[idx]!;
    const m = ins.mnemonic;

    // Ignore final function-closing `end`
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
      case "local.get":
        push(getLocal(Number(ins.immediates[0] ?? 0)));
        break;
      case "local.set": {
        const val = pop();
        emit(`${getLocal(Number(ins.immediates[0] ?? 0))} = (${val}) | 0;`);
        break;
      }
      case "local.tee": {
        const val = pop();
        const name = getLocal(Number(ins.immediates[0] ?? 0));
        emit(`${name} = (${val}) | 0;`);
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
        const b = pop();
        const a = pop();
        push(`Math.trunc(((${a}) | 0) / ((${b}) | 0)) | 0`);
        break;
      }
      case "i32.div_u": {
        const b = pop();
        const a = pop();
        push(`(Math.floor(((${a}) >>> 0) / ((${b}) >>> 0)) | 0)`);
        break;
      }
      case "i32.rem_s": {
        const b = pop();
        const a = pop();
        push(`((((${a}) | 0) % ((${b}) | 0)) | 0)`);
        break;
      }
      case "i32.rem_u": {
        const b = pop();
        const a = pop();
        push(`((((${a}) >>> 0) % ((${b}) >>> 0)) | 0)`);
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
        needsRotl = true;
        const b = pop();
        const a = pop();
        push(`rotl32(${a}, ${b})`);
        break;
      }
      case "i32.rotr": {
        needsRotr = true;
        const b = pop();
        const a = pop();
        push(`rotr32(${a}, ${b})`);
        break;
      }
      case "i32.clz":
        push(`Math.clz32(${pop()})`);
        break;
      case "i32.popcnt":
        needsPopcnt = true;
        push(`popcnt32(${pop()})`);
        break;
      case "block": {
        const label = `blk_${blockSeq++}`;
        const hasRes = ins.immediates[0] !== "void";
        const resultVar = hasRes ? `r_${tmpSeq++}` : undefined;
        if (resultVar) emit(`let ${resultVar} = 0;`);
        emit(`${label}: {`);
        indent += 1;
        frames.push({ kind: "block", labelName: label, resultVar });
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
        const hasRes = ins.immediates[0] !== "void";
        const resultVar = hasRes ? `r_${tmpSeq++}` : undefined;
        if (resultVar) emit(`let ${resultVar} = 0;`);
        emit(`if ((${cond}) !== 0) {`);
        indent += 1;
        frames.push({ kind: "if", labelName: `if_${blockSeq++}`, resultVar });
        break;
      }
      case "else": {
        const top = frames[frames.length - 1];
        if (top?.resultVar && stack.length > 0) {
          emit(`${top.resultVar} = (${pop()}) | 0;`);
        }
        indent = Math.max(1, indent - 1);
        emit("} else {");
        indent += 1;
        break;
      }
      case "end": {
        const top = frames.pop();
        if (top?.resultVar && stack.length > 0) {
          emit(`${top.resultVar} = (${pop()}) | 0;`);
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
          else if (target.kind === "func") emit(`return (${pop()}) | 0;`);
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
          else if (target.kind === "func") emit(`if ((${cond}) !== 0) return (${pop()}) | 0;`);
          else emit(`if ((${cond}) !== 0) break ${target.labelName};`);
        }
        break;
      }
      case "return": {
        if (fn.signature.results.length > 0) {
          emit(`return (${pop()}) | 0;`);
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
    emit(`return (${pop()}) | 0;`);
  }

  const helpers: string[] = [];
  if (needsRotl) {
    helpers.push("function rotl32(v, s) { s &= 31; return ((v << s) | (v >>> (32 - s))) | 0; }");
  }
  if (needsRotr) {
    helpers.push("function rotr32(v, s) { s &= 31; return ((v >>> s) | (v << (32 - s))) | 0; }");
  }
  if (needsPopcnt) {
    helpers.push(
      "function popcnt32(v) { v = v - ((v >>> 1) & 0x55555555); v = (v & 0x33333333) + ((v >>> 2) & 0x33333333); return (((v + (v >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24; }",
    );
  }

  const fnName = fn.exportName || `func_${fn.index}`;
  const params = localNames.slice(0, paramCount);
  const body = [
    ...helpers,
    `function ${fnName}(${params.join(", ")}) {`,
    ...lines,
    "}",
  ].join("\n");

  return {
    exportName: fnName,
    params,
    returnType: fn.signature.results[0] ?? "void",
    sourceCode: body,
    disassembly: formatDisassembly(fn),
    fingerprints: fingerprintWasmFunction(fn),
  };
}
