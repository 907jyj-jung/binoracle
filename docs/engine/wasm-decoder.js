import { computeShannonEntropy } from "./forensics.js";
class BinaryCursor {
    buf;
    pos = 0;
    view;
    constructor(buf) {
        this.buf = buf;
        this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    }
    get length() {
        return this.buf.length;
    }
    readByte() {
        if (this.pos >= this.buf.length) {
            throw new Error(`Unexpected EOF at offset 0x${this.pos.toString(16)}`);
        }
        return this.buf[this.pos++];
    }
    readBytes(len) {
        if (this.pos + len > this.buf.length) {
            throw new Error(`Unexpected EOF reading ${len} bytes at 0x${this.pos.toString(16)}`);
        }
        const slice = this.buf.subarray(this.pos, this.pos + len);
        this.pos += len;
        return slice;
    }
    readU32LEB() {
        let result = 0;
        let shift = 0;
        while (true) {
            const byte = this.readByte();
            result |= (byte & 0x7f) << shift;
            if ((byte & 0x80) === 0)
                return result >>> 0;
            shift += 7;
            if (shift > 35)
                throw new Error("LEB128 u32 overflow");
        }
    }
    readI32LEB() {
        let result = 0;
        let shift = 0;
        let byte = 0;
        do {
            byte = this.readByte();
            result |= (byte & 0x7f) << shift;
            shift += 7;
            if (shift > 35)
                throw new Error("LEB128 i32 overflow");
        } while ((byte & 0x80) !== 0);
        if (shift < 32 && (byte & 0x40) !== 0) {
            result |= ~0 << shift;
        }
        return result | 0;
    }
    readI64LEB() {
        let result = 0n;
        let shift = 0n;
        let byte = 0;
        do {
            byte = this.readByte();
            result |= BigInt(byte & 0x7f) << shift;
            shift += 7n;
            if (shift > 70n)
                throw new Error("LEB128 i64 overflow");
        } while ((byte & 0x80) !== 0);
        if (shift < 64n && (byte & 0x40) !== 0) {
            result |= (~0n) << shift;
        }
        return BigInt.asIntN(64, result);
    }
    readS33LEB() {
        let result = 0n;
        let shift = 0n;
        let byte = 0;
        do {
            byte = this.readByte();
            result |= BigInt(byte & 0x7f) << shift;
            shift += 7n;
            if (shift > 35n)
                throw new Error("LEB128 s33 overflow");
        } while ((byte & 0x80) !== 0);
        if (shift < 33n && (byte & 0x40) !== 0) {
            result |= (~0n) << shift;
        }
        return Number(BigInt.asIntN(33, result));
    }
    readF32() {
        if (this.pos + 4 > this.buf.length)
            throw new Error("Unexpected EOF reading f32");
        const v = this.view.getFloat32(this.pos, true);
        this.pos += 4;
        return v;
    }
    readF64() {
        if (this.pos + 8 > this.buf.length)
            throw new Error("Unexpected EOF reading f64");
        const v = this.view.getFloat64(this.pos, true);
        this.pos += 8;
        return v;
    }
    readString() {
        const len = this.readU32LEB();
        const bytes = this.readBytes(len);
        return new TextDecoder().decode(bytes);
    }
}
const SECTION_NAMES = {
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
function decodeValType(byte) {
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
const MAX_TOTAL_LOCALS = 50_000;
const VALID_NEGATIVE_BLOCKTYPES = new Set([
    -1, // 0x7f i32
    -2, // 0x7e i64
    -3, // 0x7d f32
    -4, // 0x7c f64
    -5, // 0x7b v128
    -16, // 0x70 funcref
    -17, // 0x6f externref
    -64, // 0x40 void
]);
function decodeBlockType(cur, types) {
    const v = cur.readS33LEB();
    if (v === -64)
        return "void";
    if (v < 0) {
        if (!VALID_NEGATIVE_BLOCKTYPES.has(v)) {
            throw new Error(`Invalid WASM negative blocktype: ${v}`);
        }
        return decodeValType(v & 0x7f);
    }
    const ft = types[v];
    if (ft) {
        return `type[${v}]:(${ft.params.join(",")})->(${ft.results.join(",") || "void"})`;
    }
    return `type[${v}]`;
}
function readConstExpr(cur) {
    let value = 0;
    let terminated = false;
    while (cur.pos < cur.length) {
        const op = cur.readByte();
        if (op === 0x0b) {
            terminated = true;
            break;
        }
        switch (op) {
            case 0x41:
                value = cur.readI32LEB();
                break;
            case 0x42:
                value = `${cur.readI64LEB()}n`;
                break;
            case 0x43:
                value = cur.readF32();
                break;
            case 0x44:
                value = cur.readF64();
                break;
            case 0x23:
                value = `global[${cur.readU32LEB()}]`;
                break;
            case 0xd0:
                cur.readByte();
                value = "null";
                break;
            case 0xd2:
                value = `func[${cur.readU32LEB()}]`;
                break;
            default:
                throw new Error(`Unsupported opcode 0x${op.toString(16)} in WASM constant expression`);
        }
    }
    if (!terminated) {
        throw new Error("Unterminated WASM constant expression (missing 0x0b end opcode)");
    }
    return value;
}
const SIMPLE_OPCODES = {
    0x00: "unreachable",
    0x01: "nop",
    0x05: "else",
    0x0b: "end",
    0x0f: "return",
    0x1a: "drop",
    0x1b: "select",
    // i32 comparisons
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
    // i64 comparisons
    0x50: "i64.eqz",
    0x51: "i64.eq",
    0x52: "i64.ne",
    0x53: "i64.lt_s",
    0x54: "i64.lt_u",
    0x55: "i64.gt_s",
    0x56: "i64.gt_u",
    0x57: "i64.le_s",
    0x58: "i64.le_u",
    0x59: "i64.ge_s",
    0x5a: "i64.ge_u",
    // f32 comparisons
    0x5b: "f32.eq",
    0x5c: "f32.ne",
    0x5d: "f32.lt",
    0x5e: "f32.gt",
    0x5f: "f32.le",
    0x60: "f32.ge",
    // f64 comparisons
    0x61: "f64.eq",
    0x62: "f64.ne",
    0x63: "f64.lt",
    0x64: "f64.gt",
    0x65: "f64.le",
    0x66: "f64.ge",
    // i32 numeric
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
    // i64 numeric
    0x79: "i64.clz",
    0x7a: "i64.ctz",
    0x7b: "i64.popcnt",
    0x7c: "i64.add",
    0x7d: "i64.sub",
    0x7e: "i64.mul",
    0x7f: "i64.div_s",
    0x80: "i64.div_u",
    0x81: "i64.rem_s",
    0x82: "i64.rem_u",
    0x83: "i64.and",
    0x84: "i64.or",
    0x85: "i64.xor",
    0x86: "i64.shl",
    0x87: "i64.shr_s",
    0x88: "i64.shr_u",
    0x89: "i64.rotl",
    0x8a: "i64.rotr",
    // f32 numeric
    0x8b: "f32.abs",
    0x8c: "f32.neg",
    0x8d: "f32.ceil",
    0x8e: "f32.floor",
    0x8f: "f32.trunc",
    0x90: "f32.nearest",
    0x91: "f32.sqrt",
    0x92: "f32.add",
    0x93: "f32.sub",
    0x94: "f32.mul",
    0x95: "f32.div",
    0x96: "f32.min",
    0x97: "f32.max",
    0x98: "f32.copysign",
    // f64 numeric
    0x99: "f64.abs",
    0x9a: "f64.neg",
    0x9b: "f64.ceil",
    0x9c: "f64.floor",
    0x9d: "f64.trunc",
    0x9e: "f64.nearest",
    0x9f: "f64.sqrt",
    0xa0: "f64.add",
    0xa1: "f64.sub",
    0xa2: "f64.mul",
    0xa3: "f64.div",
    0xa4: "f64.min",
    0xa5: "f64.max",
    0xa6: "f64.copysign",
    // conversions & reinterpret & sign-extension
    0xa7: "i32.wrap_i64",
    0xa8: "i32.trunc_f32_s",
    0xa9: "i32.trunc_f32_u",
    0xaa: "i32.trunc_f64_s",
    0xab: "i32.trunc_f64_u",
    0xac: "i64.extend_i32_s",
    0xad: "i64.extend_i32_u",
    0xae: "i64.trunc_f32_s",
    0xaf: "i64.trunc_f32_u",
    0xb0: "i64.trunc_f64_s",
    0xb1: "i64.trunc_f64_u",
    0xb2: "f32.convert_i32_s",
    0xb3: "f32.convert_i32_u",
    0xb4: "f32.convert_i64_s",
    0xb5: "f32.convert_i64_u",
    0xb6: "f32.demote_f64",
    0xb7: "f64.convert_i32_s",
    0xb8: "f64.convert_i32_u",
    0xb9: "f64.convert_i64_s",
    0xba: "f64.convert_i64_u",
    0xbb: "f64.promote_f32",
    0xbc: "i32.reinterpret_f32",
    0xbd: "i64.reinterpret_f64",
    0xbe: "f32.reinterpret_i32",
    0xbf: "f64.reinterpret_i64",
    0xc0: "i32.extend8_s",
    0xc1: "i32.extend16_s",
    0xc2: "i64.extend8_s",
    0xc3: "i64.extend16_s",
    0xc4: "i64.extend32_s",
};
const FC_SAT_TRUNC_OPCODES = {
    0x00: "i32.trunc_sat_f32_s",
    0x01: "i32.trunc_sat_f32_u",
    0x02: "i32.trunc_sat_f64_s",
    0x03: "i32.trunc_sat_f64_u",
    0x04: "i64.trunc_sat_f32_s",
    0x05: "i64.trunc_sat_f32_u",
    0x06: "i64.trunc_sat_f64_s",
    0x07: "i64.trunc_sat_f64_u",
};
const MEMORY_OPCODES = {
    0x28: "i32.load",
    0x29: "i64.load",
    0x2a: "f32.load",
    0x2b: "f64.load",
    0x2c: "i32.load8_s",
    0x2d: "i32.load8_u",
    0x2e: "i32.load16_s",
    0x2f: "i32.load16_u",
    0x30: "i64.load8_s",
    0x31: "i64.load8_u",
    0x32: "i64.load16_s",
    0x33: "i64.load16_u",
    0x34: "i64.load32_s",
    0x35: "i64.load32_u",
    0x36: "i32.store",
    0x37: "i64.store",
    0x38: "f32.store",
    0x39: "f64.store",
    0x3a: "i32.store8",
    0x3b: "i32.store16",
    0x3c: "i64.store8",
    0x3d: "i64.store16",
    0x3e: "i64.store32",
};
function decodeInstructions(codeBytes, baseOffset, types = []) {
    const cur = new BinaryCursor(codeBytes);
    const instructions = [];
    while (cur.pos < cur.length) {
        const offset = baseOffset + cur.pos;
        const op = cur.readByte();
        if (SIMPLE_OPCODES[op]) {
            instructions.push({ offset, opcode: op, mnemonic: SIMPLE_OPCODES[op], immediates: [] });
            continue;
        }
        if (MEMORY_OPCODES[op]) {
            const align = cur.readU32LEB();
            const memOff = cur.readU32LEB();
            instructions.push({
                offset,
                opcode: op,
                mnemonic: MEMORY_OPCODES[op],
                immediates: [`align=${align}`, `offset=${memOff}`],
            });
            continue;
        }
        switch (op) {
            case 0x02:
                instructions.push({ offset, opcode: op, mnemonic: "block", immediates: [decodeBlockType(cur, types)] });
                break;
            case 0x03:
                instructions.push({ offset, opcode: op, mnemonic: "loop", immediates: [decodeBlockType(cur, types)] });
                break;
            case 0x04:
                instructions.push({ offset, opcode: op, mnemonic: "if", immediates: [decodeBlockType(cur, types)] });
                break;
            case 0x0c:
                instructions.push({ offset, opcode: op, mnemonic: "br", immediates: [cur.readU32LEB()] });
                break;
            case 0x0d:
                instructions.push({ offset, opcode: op, mnemonic: "br_if", immediates: [cur.readU32LEB()] });
                break;
            case 0x0e: {
                const count = cur.readU32LEB();
                const targets = [];
                for (let i = 0; i < count; i++)
                    targets.push(cur.readU32LEB());
                const def = cur.readU32LEB();
                instructions.push({
                    offset,
                    opcode: op,
                    mnemonic: "br_table",
                    immediates: [...targets, `default=${def}`],
                });
                break;
            }
            case 0x10:
                instructions.push({ offset, opcode: op, mnemonic: "call", immediates: [cur.readU32LEB()] });
                break;
            case 0x11: {
                const typeIdx = cur.readU32LEB();
                const tableIdx = cur.readU32LEB();
                instructions.push({ offset, opcode: op, mnemonic: "call_indirect", immediates: [typeIdx, tableIdx] });
                break;
            }
            case 0x1c: {
                const count = cur.readU32LEB();
                const valTypes = [];
                for (let i = 0; i < count; i++)
                    valTypes.push(decodeValType(cur.readByte()));
                instructions.push({ offset, opcode: op, mnemonic: "select", immediates: valTypes });
                break;
            }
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
            case 0x3f:
                instructions.push({ offset, opcode: op, mnemonic: "memory.size", immediates: [cur.readByte()] });
                break;
            case 0x40:
                instructions.push({ offset, opcode: op, mnemonic: "memory.grow", immediates: [cur.readByte()] });
                break;
            case 0x41:
                instructions.push({ offset, opcode: op, mnemonic: "i32.const", immediates: [cur.readI32LEB()] });
                break;
            case 0x42:
                instructions.push({ offset, opcode: op, mnemonic: "i64.const", immediates: [`${cur.readI64LEB()}n`] });
                break;
            case 0x43:
                instructions.push({ offset, opcode: op, mnemonic: "f32.const", immediates: [cur.readF32()] });
                break;
            case 0x44:
                instructions.push({ offset, opcode: op, mnemonic: "f64.const", immediates: [cur.readF64()] });
                break;
            case 0xfc: {
                const subOp = cur.readU32LEB();
                const combined = (0xfc << 8) | (subOp & 0xff);
                if (FC_SAT_TRUNC_OPCODES[subOp]) {
                    instructions.push({
                        offset,
                        opcode: combined,
                        mnemonic: FC_SAT_TRUNC_OPCODES[subOp],
                        immediates: [],
                    });
                }
                else if (subOp === 0x08) {
                    const dataIdx = cur.readU32LEB();
                    const memIdx = cur.readByte();
                    instructions.push({ offset, opcode: combined, mnemonic: "memory.init", immediates: [dataIdx, memIdx] });
                }
                else if (subOp === 0x09) {
                    const dataIdx = cur.readU32LEB();
                    instructions.push({ offset, opcode: combined, mnemonic: "data.drop", immediates: [dataIdx] });
                }
                else if (subOp === 0x0a) {
                    const dstMem = cur.readByte();
                    const srcMem = cur.readByte();
                    instructions.push({ offset, opcode: combined, mnemonic: "memory.copy", immediates: [dstMem, srcMem] });
                }
                else if (subOp === 0x0b) {
                    const memIdx = cur.readByte();
                    instructions.push({ offset, opcode: combined, mnemonic: "memory.fill", immediates: [memIdx] });
                }
                else if (subOp === 0x0c) {
                    const elemIdx = cur.readU32LEB();
                    const tableIdx = cur.readU32LEB();
                    instructions.push({ offset, opcode: combined, mnemonic: "table.init", immediates: [elemIdx, tableIdx] });
                }
                else if (subOp === 0x0d) {
                    const elemIdx = cur.readU32LEB();
                    instructions.push({ offset, opcode: combined, mnemonic: "elem.drop", immediates: [elemIdx] });
                }
                else if (subOp === 0x0e) {
                    const dstTable = cur.readU32LEB();
                    const srcTable = cur.readU32LEB();
                    instructions.push({ offset, opcode: combined, mnemonic: "table.copy", immediates: [dstTable, srcTable] });
                }
                else if (subOp === 0x0f) {
                    instructions.push({ offset, opcode: combined, mnemonic: "table.grow", immediates: [cur.readU32LEB()] });
                }
                else if (subOp === 0x10) {
                    instructions.push({ offset, opcode: combined, mnemonic: "table.size", immediates: [cur.readU32LEB()] });
                }
                else if (subOp === 0x11) {
                    instructions.push({ offset, opcode: combined, mnemonic: "table.fill", immediates: [cur.readU32LEB()] });
                }
                else {
                    instructions.push({
                        offset,
                        opcode: combined,
                        mnemonic: `op_0xfc_${subOp.toString(16).padStart(2, "0")}`,
                        immediates: [],
                    });
                }
                break;
            }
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
 * memory declarations, exports, locals, and disassembled bytecode instructions (120+ opcodes).
 */
export function decodeWasmModule(bytes) {
    if (bytes.length < 8 ||
        bytes[0] !== 0x00 ||
        bytes[1] !== 0x61 ||
        bytes[2] !== 0x73 ||
        bytes[3] !== 0x6d) {
        throw new Error("Invalid WebAssembly magic header (expected \\0asm).");
    }
    const version = ((bytes[4] ?? 0) | ((bytes[5] ?? 0) << 8) | ((bytes[6] ?? 0) << 16) | ((bytes[7] ?? 0) << 24)) >>>
        0;
    const cur = new BinaryCursor(bytes);
    cur.pos = 8;
    const types = [];
    const globals = [];
    const dataSegments = [];
    const funcTypeIndices = [];
    const exports = [];
    const functions = [];
    const sections = [];
    let importedFuncCount = 0;
    let importedGlobalCount = 0;
    let hasMemory = false;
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
            const count = secCur.readU32LEB();
            for (let i = 0; i < count; i++) {
                const form = secCur.readByte();
                if (form !== 0x60)
                    throw new Error(`Unsupported WASM type form 0x${form.toString(16)}`);
                const pCount = secCur.readU32LEB();
                const params = [];
                for (let p = 0; p < pCount; p++)
                    params.push(decodeValType(secCur.readByte()));
                const rCount = secCur.readU32LEB();
                const results = [];
                for (let r = 0; r < rCount; r++)
                    results.push(decodeValType(secCur.readByte()));
                types.push({ params, results });
            }
        }
        else if (secId === 2) {
            const count = secCur.readU32LEB();
            for (let i = 0; i < count; i++) {
                secCur.readString();
                secCur.readString();
                const kind = secCur.readByte();
                if (kind === 0x00) {
                    secCur.readU32LEB();
                    importedFuncCount += 1;
                }
                else if (kind === 0x01) {
                    secCur.readByte();
                    const flags = secCur.readByte();
                    secCur.readU32LEB();
                    if (flags & 1)
                        secCur.readU32LEB();
                }
                else if (kind === 0x02) {
                    hasMemory = true;
                    const flags = secCur.readByte();
                    secCur.readU32LEB();
                    if (flags & 1)
                        secCur.readU32LEB();
                }
                else if (kind === 0x03) {
                    secCur.readByte();
                    secCur.readByte();
                    importedGlobalCount += 1;
                }
            }
        }
        else if (secId === 3) {
            const count = secCur.readU32LEB();
            for (let i = 0; i < count; i++) {
                funcTypeIndices.push(secCur.readU32LEB());
            }
        }
        else if (secId === 5) {
            const count = secCur.readU32LEB();
            if (count > 0)
                hasMemory = true;
        }
        else if (secId === 6) {
            const count = secCur.readU32LEB();
            for (let i = 0; i < count; i++) {
                const valType = decodeValType(secCur.readByte());
                const mutable = secCur.readByte() === 0x01;
                const initValue = readConstExpr(secCur);
                globals.push({
                    index: importedGlobalCount + i,
                    valType,
                    mutable,
                    initValue,
                });
            }
        }
        else if (secId === 7) {
            const count = secCur.readU32LEB();
            const kindNames = {
                0: "func",
                1: "table",
                2: "memory",
                3: "global",
            };
            for (let i = 0; i < count; i++) {
                const name = secCur.readString();
                const kindByte = secCur.readByte();
                const index = secCur.readU32LEB();
                const kind = kindNames[kindByte] ?? "func";
                if (kind === "memory")
                    hasMemory = true;
                exports.push({ name, kind, index });
            }
        }
        else if (secId === 10) {
            const count = secCur.readU32LEB();
            for (let i = 0; i < count; i++) {
                const bodySize = secCur.readU32LEB();
                const bodyOffset = secStart + secCur.pos;
                const bodyBytes = secCur.readBytes(bodySize);
                const bodyCur = new BinaryCursor(bodyBytes);
                const localDeclCount = bodyCur.readU32LEB();
                const locals = [];
                let totalLocals = 0;
                for (let d = 0; d < localDeclCount; d++) {
                    const n = bodyCur.readU32LEB();
                    const t = decodeValType(bodyCur.readByte());
                    if (n > MAX_TOTAL_LOCALS || totalLocals + n > MAX_TOTAL_LOCALS) {
                        throw new Error(`WASM function locals exceed safety cap (${MAX_TOTAL_LOCALS})`);
                    }
                    totalLocals += n;
                    for (let k = 0; k < n; k++)
                        locals.push(t);
                }
                const instrBytes = bodyBytes.subarray(bodyCur.pos);
                const instructions = decodeInstructions(instrBytes, bodyOffset + bodyCur.pos, types);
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
        else if (secId === 11) {
            const count = secCur.readU32LEB();
            for (let i = 0; i < count; i++) {
                const flags = secCur.readU32LEB();
                let memIdx = 0;
                let offset = 0;
                let passive = false;
                if (flags === 0) {
                    const init = readConstExpr(secCur);
                    offset = typeof init === "number" ? init : 0;
                }
                else if (flags === 1) {
                    passive = true;
                }
                else if (flags === 2) {
                    memIdx = secCur.readU32LEB();
                    const init = readConstExpr(secCur);
                    offset = typeof init === "number" ? init : 0;
                }
                else {
                    throw new Error(`Invalid WASM data segment flags: ${flags}`);
                }
                const byteLen = secCur.readU32LEB();
                const segBytes = new Uint8Array(secCur.readBytes(byteLen));
                dataSegments.push({
                    offset,
                    bytes: segBytes,
                    ...(passive ? { passive: true } : {}),
                    ...(memIdx !== 0 ? { memoryIndex: memIdx } : {}),
                });
            }
        }
    }
    for (const fn of functions) {
        if (!fn.exportName) {
            fn.exportName = exports.find((e) => e.kind === "func" && e.index === fn.index)?.name;
        }
    }
    const memoryExportName = exports.find((e) => e.kind === "memory")?.name;
    return { version, types, globals, dataSegments, exports, functions, sections, hasMemory, memoryExportName };
}
export function formatDisassembly(fn) {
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
        if (ins.mnemonic === "block" ||
            ins.mnemonic === "loop" ||
            ins.mnemonic === "if" ||
            ins.mnemonic === "else") {
            indent += 1;
        }
    }
    return lines.join("\n");
}
