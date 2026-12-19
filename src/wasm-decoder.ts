import { computeShannonEntropy } from "./forensics.js";
import type {
  BinarySectionInfo,
  WasmFuncType,
  WasmFunctionBody,
  WasmInstruction,
  WasmModuleInfo,
  WasmValType,
} from "./types.js";

class BinaryCursor {
  public pos = 0;
  constructor(private readonly buf: Uint8Array) {}

  get length(): number {
    return this.buf.length;
  }

  readByte(): number {
    if (this.pos >= this.buf.length) {
      throw new Error(`Unexpected EOF at offset 0x${this.pos.toString(16)}`);
    }
    return this.buf[this.pos++]!;
  }

  readBytes(len: number): Uint8Array {
    if (this.pos + len > this.buf.length) {
      throw new Error(`Unexpected EOF reading ${len} bytes at 0x${this.pos.toString(16)}`);
    }
    const slice = this.buf.subarray(this.pos, this.pos + len);
    this.pos += len;
    return slice;
  }

  readU32LEB(): number {
    let result = 0;
    let shift = 0;
    while (true) {
      const byte = this.readByte();
      result |= (byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) return result >>> 0;
      shift += 7;
      if (shift > 35) throw new Error("LEB128 u32 overflow");
    }
  }

  readI32LEB(): number {
    let result = 0;
    let shift = 0;
    let byte = 0;
    do {
      byte = this.readByte();
      result |= (byte & 0x7f) << shift;
      shift += 7;
      if (shift > 35) throw new Error("LEB128 i32 overflow");
    } while ((byte & 0x80) !== 0);
    if (shift < 32 && (byte & 0x40) !== 0) {
      result |= ~0 << shift;
    }
    return result | 0;
  }

  readString(): string {
    const len = this.readU32LEB();
    const bytes = this.readBytes(len);
    return new TextDecoder().decode(bytes);
  }
}

const SECTION_NAMES: Record<number, string> = {
  0: "custom",
  1: "type",
  2: "import",
  3: "function",
  4: "table",
  5: "memory",
  6: "global",
  7: "export",
  8: "start",
  9: "element",
  10: "code",
  11: "data",
};

function decodeValType(byte: number): WasmValType {
  switch (byte) {
    case 0x7f:
      return "i32";
    case 0x7e:
      return "i64";
    case 0x7d:
      return "f32";
    case 0x7c:
      return "f64";
    case 0x7b:
      return "v128";
    case 0x70:
      return "funcref";
    case 0x6f:
      return "externref";
    default:
      return "i32";
  }
}

function decodeBlockType(byte: number): string {
  if (byte === 0x40) return "void";
  return decodeValType(byte);
}

const SIMPLE_OPCODES: Record<number, string> = {
  0x00: "unreachable",
  0x01: "nop",
  0x05: "else",
  0x0b: "end",
  0x0f: "return",
  0x1a: "drop",
  0x1b: "select",
  0x45: "i32.eqz",
  0x46: "i32.eq",
  0x47: "i32.ne",
  0x48: "i32.lt_s",
  0x49: "i32.lt_u",
  0x4a: "i32.gt_s",
  0x4b: "i32.gt_u",
  0x4c: "i32.le_s",
  0x4d: "i32.le_u",
  0x4e: "i32.ge_s",
  0x4f: "i32.ge_u",
  0x67: "i32.clz",
  0x68: "i32.ctz",
  0x69: "i32.popcnt",
  0x6a: "i32.add",
  0x6b: "i32.sub",
  0x6c: "i32.mul",
  0x6d: "i32.div_s",
  0x6e: "i32.div_u",
  0x6f: "i32.rem_s",
  0x70: "i32.rem_u",
  0x71: "i32.and",
  0x72: "i32.or",
  0x73: "i32.xor",
  0x74: "i32.shl",
  0x75: "i32.shr_s",
  0x76: "i32.shr_u",
  0x77: "i32.rotl",
  0x78: "i32.rotr",
};

function decodeInstructions(codeBytes: Uint8Array, baseOffset: number): WasmInstruction[] {
  const cur = new BinaryCursor(codeBytes);
  const instructions: WasmInstruction[] = [];

  while (cur.pos < cur.length) {
    const offset = baseOffset + cur.pos;
    const op = cur.readByte();

    if (SIMPLE_OPCODES[op]) {
      instructions.push({ offset, opcode: op, mnemonic: SIMPLE_OPCODES[op]!, immediates: [] });
      continue;
    }

    switch (op) {
      case 0x02:
        instructions.push({ offset, opcode: op, mnemonic: "block", immediates: [decodeBlockType(cur.readByte())] });
        break;
      case 0x03:
        instructions.push({ offset, opcode: op, mnemonic: "loop", immediates: [decodeBlockType(cur.readByte())] });
        break;
      case 0x04:
        instructions.push({ offset, opcode: op, mnemonic: "if", immediates: [decodeBlockType(cur.readByte())] });
        break;
      case 0x0c:
        instructions.push({ offset, opcode: op, mnemonic: "br", immediates: [cur.readU32LEB()] });
        break;
      case 0x0d:
        instructions.push({ offset, opcode: op, mnemonic: "br_if", immediates: [cur.readU32LEB()] });
        break;
      case 0x10:
        instructions.push({ offset, opcode: op, mnemonic: "call", immediates: [cur.readU32LEB()] });
        break;
      case 0x20:
        instructions.push({ offset, opcode: op, mnemonic: "local.get", immediates: [cur.readU32LEB()] });
        break;
      case 0x21:
        instructions.push({ offset, opcode: op, mnemonic: "local.set", immediates: [cur.readU32LEB()] });
        break;
      case 0x22:
        instructions.push({ offset, opcode: op, mnemonic: "local.tee", immediates: [cur.readU32LEB()] });
        break;
      case 0x23:
        instructions.push({ offset, opcode: op, mnemonic: "global.get", immediates: [cur.readU32LEB()] });
        break;
      case 0x24:
        instructions.push({ offset, opcode: op, mnemonic: "global.set", immediates: [cur.readU32LEB()] });
        break;
      case 0x28: {
        const align = cur.readU32LEB();
        const memOff = cur.readU32LEB();
        instructions.push({ offset, opcode: op, mnemonic: "i32.load", immediates: [`align=${align}`, `offset=${memOff}`] });
        break;
      }
      case 0x36: {
        const align = cur.readU32LEB();
        const memOff = cur.readU32LEB();
        instructions.push({ offset, opcode: op, mnemonic: "i32.store", immediates: [`align=${align}`, `offset=${memOff}`] });
        break;
      }
      case 0x41:
        instructions.push({ offset, opcode: op, mnemonic: "i32.const", immediates: [cur.readI32LEB()] });
        break;
      default:
        instructions.push({
          offset,
          opcode: op,
          mnemonic: `op_0x${op.toString(16).padStart(2, "0")}`,
          immediates: [],
        });
        break;
    }
  }

  return instructions;
}

/**
 * Parses a raw WebAssembly 1.0 binary buffer from scratch into sections, type signatures,
 * exports, locals, and disassembled bytecode instructions.
 */
export function decodeWasmModule(bytes: Uint8Array): WasmModuleInfo {
  if (
    bytes.length < 8 ||
    bytes[0] !== 0x00 ||
    bytes[1] !== 0x61 ||
    bytes[2] !== 0x73 ||
    bytes[3] !== 0x6d
  ) {
    throw new Error("Invalid WebAssembly magic header (expected \\0asm).");
  }

  const version =
    ((bytes[4] ?? 0) | ((bytes[5] ?? 0) << 8) | ((bytes[6] ?? 0) << 16) | ((bytes[7] ?? 0) << 24)) >>>
    0;
  const cur = new BinaryCursor(bytes);
  cur.pos = 8;

  const types: WasmFuncType[] = [];
  const funcTypeIndices: number[] = [];
  const exports: WasmModuleInfo["exports"] = [];
  const functions: WasmFunctionBody[] = [];
  const sections: BinarySectionInfo[] = [];
  let importedFuncCount = 0;

  while (cur.pos < cur.length) {
    const secId = cur.readByte();
    const secSize = cur.readU32LEB();
    const secStart = cur.pos;
    const secBytes = cur.readBytes(secSize);
    const secCur = new BinaryCursor(secBytes);

    const entropy = computeShannonEntropy(secBytes);
    sections.push({
      name: SECTION_NAMES[secId] ?? `section_${secId}`,
      offset: secStart,
      size: secSize,
      entropy,
      suspiciousPacked: entropy >= 7.0 && secSize >= 256,
    });

    if (secId === 1) {
      // Type section
      const count = secCur.readU32LEB();
      for (let i = 0; i < count; i++) {
        const form = secCur.readByte();
        if (form !== 0x60) throw new Error(`Unsupported WASM type form 0x${form.toString(16)}`);
        const pCount = secCur.readU32LEB();
        const params: WasmValType[] = [];
        for (let p = 0; p < pCount; p++) params.push(decodeValType(secCur.readByte()));
        const rCount = secCur.readU32LEB();
        const results: WasmValType[] = [];
        for (let r = 0; r < rCount; r++) results.push(decodeValType(secCur.readByte()));
        types.push({ params, results });
      }
    } else if (secId === 2) {
      // Import section (track imported function index offset)
      const count = secCur.readU32LEB();
      for (let i = 0; i < count; i++) {
        secCur.readString();
        secCur.readString();
        const kind = secCur.readByte();
        if (kind === 0x00) {
          secCur.readU32LEB();
          importedFuncCount += 1;
        } else if (kind === 0x01) {
          secCur.readByte();
          const flags = secCur.readByte();
          secCur.readU32LEB();
          if (flags & 1) secCur.readU32LEB();
        } else if (kind === 0x02) {
          const flags = secCur.readByte();
          secCur.readU32LEB();
          if (flags & 1) secCur.readU32LEB();
        } else if (kind === 0x03) {
          secCur.readByte();
          secCur.readByte();
        }
      }
    } else if (secId === 3) {
      // Function section
      const count = secCur.readU32LEB();
      for (let i = 0; i < count; i++) {
        funcTypeIndices.push(secCur.readU32LEB());
      }
    } else if (secId === 7) {
      // Export section
      const count = secCur.readU32LEB();
      const kindNames: Record<number, "func" | "table" | "memory" | "global"> = {
        0: "func",
        1: "table",
        2: "memory",
        3: "global",
      };
      for (let i = 0; i < count; i++) {
        const name = secCur.readString();
        const kindByte = secCur.readByte();
        const index = secCur.readU32LEB();
        exports.push({ name, kind: kindNames[kindByte] ?? "func", index });
      }
    } else if (secId === 10) {
      // Code section
      const count = secCur.readU32LEB();
      for (let i = 0; i < count; i++) {
        const bodySize = secCur.readU32LEB();
        const bodyOffset = secStart + secCur.pos;
        const bodyBytes = secCur.readBytes(bodySize);
        const bodyCur = new BinaryCursor(bodyBytes);

        const localDeclCount = bodyCur.readU32LEB();
        const locals: WasmValType[] = [];
        for (let d = 0; d < localDeclCount; d++) {
          const n = bodyCur.readU32LEB();
          const t = decodeValType(bodyCur.readByte());
          for (let k = 0; k < n; k++) locals.push(t);
        }

        const instrBytes = bodyBytes.subarray(bodyCur.pos);
        const instructions = decodeInstructions(instrBytes, bodyOffset + bodyCur.pos);
        const funcIndex = importedFuncCount + i;
        const typeIndex = funcTypeIndices[i] ?? 0;
        const signature = types[typeIndex] ?? { params: [], results: [] };
        const exp = exports.find((e) => e.kind === "func" && e.index === funcIndex);

        functions.push({
          index: funcIndex,
          exportName: exp?.name,
          typeIndex,
          signature,
          locals,
          instructions,
          rawCodeBytes: bodySize,
        });
      }
    }
  }

  // Attach export names in case export section appeared after code section
  for (const fn of functions) {
    if (!fn.exportName) {
      fn.exportName = exports.find((e) => e.kind === "func" && e.index === fn.index)?.name;
    }
  }

  return { version, types, exports, functions, sections };
}

export function formatDisassembly(fn: WasmFunctionBody): string {
  const header = `; func[${fn.index}] ${fn.exportName ?? "anonymous"}(${fn.signature.params.join(", ")}) -> ${fn.signature.results.join(", ") || "void"}`;
  let indent = 1;
  const lines = [header];

  for (const ins of fn.instructions) {
    if (ins.mnemonic === "else" || ins.mnemonic === "end") {
      indent = Math.max(0, indent - 1);
    }
    const addr = `0x${ins.offset.toString(16).padStart(4, "0")}`;
    const imm = ins.immediates.length > 0 ? ` ${ins.immediates.join(" ")}` : "";
    lines.push(`${addr}  ${"  ".repeat(indent)}${ins.mnemonic}${imm}`);
    if (
      ins.mnemonic === "block" ||
      ins.mnemonic === "loop" ||
      ins.mnemonic === "if" ||
      ins.mnemonic === "else"
    ) {
      indent += 1;
    }
  }
  return lines.join("\n");
}
