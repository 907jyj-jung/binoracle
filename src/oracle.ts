import { randomBytes } from "node:crypto";
import vm from "node:vm";
import {
  runOracleWithCompiler,
  shrinkCounterexample,
  type CandidateBatchResult,
  type CandidateRunner,
  type ProveOptions,
  type RawVal,
} from "./browser-oracle.js";
import type { EquivalenceProof } from "./types.js";
import { isSafeJsIdent } from "./wasm-lifter.js";

export { shrinkCounterexample };

function serializeValLiteral(v: RawVal): string {
  if (typeof v === "bigint") return `${v}n`;
  if (Object.is(v, -0)) return "-0";
  if (Number.isNaN(v)) return "NaN";
  if (v === Infinity) return "Infinity";
  if (v === -Infinity) return "-Infinity";
  return String(v);
}

function serializeMemLiteral(mem: Uint8Array | undefined): string {
  if (!mem) return "null";
  const latin1 = Buffer.from(mem.buffer, mem.byteOffset, mem.byteLength).toString("latin1");
  return JSON.stringify(latin1);
}

function decodePackedResults(packed: string, expectMem: boolean): CandidateBatchResult[] {
  const results: CandidateBatchResult[] = [];
  let pos = 0;
  const total = packed.length;

  const readLenField = (): string => {
    const colon = packed.indexOf(":", pos);
    if (colon === -1) throw new Error("Malformed VM response frame");
    const len = Number(packed.slice(pos, colon));
    if (!Number.isInteger(len) || len < 0 || colon + 1 + len > total) {
      throw new Error("Invalid VM response frame length");
    }
    const val = packed.slice(colon + 1, colon + 1 + len);
    pos = colon + 1 + len;
    return val;
  };

  while (pos < total) {
    const tag = packed[pos++];
    if (tag === "E") {
      const errName = readLenField();
      if (packed[pos] !== "|") throw new Error("Malformed VM error separator");
      pos++;
      const errMsg = readLenField();
      results.push({ ok: false, errorName: errName, error: errMsg });
      continue;
    }
    if (tag === "N" || tag === "B") {
      const valStr = readLenField();
      if (packed[pos] !== "|") throw new Error("Malformed VM value separator");
      pos++;
      const memStr = readLenField();
      const value: RawVal = tag === "B" ? BigInt(valStr) : valStr === "-0" ? -0 : Number(valStr);
      let mem: Uint8Array | undefined;
      if (expectMem && memStr.length > 0) {
        mem = new Uint8Array(memStr.length);
        for (let i = 0; i < memStr.length; i++) {
          mem[i] = memStr.charCodeAt(i) & 0xff;
        }
      }
      results.push({ ok: true, value, mem });
      continue;
    }
    throw new Error(`Unknown VM response tag: ${String(tag)}`);
  }

  return results;
}

function makeTypedError(name: string | undefined, message: string): Error {
  const err = new Error(message);
  if (name) err.name = name;
  return err;
}

function compileCandidateInVm(candidateCode: string, exportName: string): CandidateRunner {
  if (!isSafeJsIdent(exportName)) {
    throw new Error(`Invalid or unsafe export function identifier: ${exportName}`);
  }

  // Random unforgeable global lexical const binding so candidateCode cannot shadow/spoof IPC.
  const rtIdent = `__bo_rt_${randomBytes(12).toString("hex")}`;

  // Strictly isolated VM realm:
  // - Null-prototype sandbox with ZERO host-realm objects/constructors passed in
  // - codeGeneration: { strings: false, wasm: false } blocks eval/Function/constructor.constructor
  // - microtaskMode: "afterEvaluate" ensures queued Promise microtasks execute INSIDE the timeout!
  // - ZERO mutable globalThis.__bo_* IPC: inputs are serialized as literals, outputs return as a
  //   single length-prefixed primitive string produced using prelude-captured pristine intrinsics.
  const sandbox = Object.create(null) as Record<string, unknown>;
  const ctx = vm.createContext(sandbox, {
    codeGeneration: { strings: false, wasm: false },
    microtaskMode: "afterEvaluate",
  });

  const preludeCode = `
Object.defineProperty(globalThis, "Promise", { value: undefined, writable: false, configurable: false });
Object.defineProperty(globalThis, "queueMicrotask", { value: undefined, writable: false, configurable: false });
const ${rtIdent} = (() => {
  const __fromCharCode = String.fromCharCode;
  const __charCodeAt = Function.prototype.call.bind(String.prototype.charCodeAt);
  const __apply = Function.prototype.call.bind(Function.prototype.apply);
  const __subarray = Function.prototype.call.bind(Uint8Array.prototype.subarray);
  const __bufLen = Function.prototype.call.bind(
    Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), "length").get,
  );
  const __Uint8Array = Uint8Array;
  const __Array = Array;
  const __Number = Number;
  const __String = String;
  const __ObjectIs = Object.is;
  const __Error = Error;
  let __target = undefined;
  let __vmMem = new __Uint8Array(0);

  function __numStr(v) {
    return __ObjectIs(v, -0) ? "-0" : __String(v);
  }

  function __encodeMem(buf) {
    const len = __bufLen(buf);
    let out = "";
    for (let i = 0; i < len; i += 1024) {
      const end = i + 1024 < len ? i + 1024 : len;
      out += __apply(__fromCharCode, null, __subarray(buf, i, end));
    }
    return out;
  }

  function __invokeOne(args, memIn) {
    try {
      const hasMem = typeof memIn === "string";
      const n = args.length | 0;
      const callArgs = new __Array(hasMem ? n + 1 : n);
      for (let i = 0; i < n; i++) {
        callArgs[i] = args[i];
      }
      if (hasMem) {
        const len = memIn.length | 0;
        if (__bufLen(__vmMem) !== len) __vmMem = new __Uint8Array(len);
        for (let i = 0; i < len; i++) {
          __vmMem[i] = __charCodeAt(memIn, i) & 0xff;
        }
        callArgs[n] = __vmMem;
      }
      const res = __apply(__target, undefined, callArgs);
      const isBig = typeof res === "bigint";
      const valStr = isBig ? __String(res) : __numStr(__Number(res));
      const memStr = hasMem ? __encodeMem(__vmMem) : "";
      return (isBig ? "B" : "N") + valStr.length + ":" + valStr + "|" + memStr.length + ":" + memStr;
    } catch (e) {
      const errName =
        e && typeof e === "object" && typeof e.name === "string" && e.name ? e.name : "Error";
      const errMsg =
        e && typeof e === "object" && typeof e.message === "string" && e.message
          ? e.message
          : typeof e === "string" && e
            ? e
            : "Candidate threw error";
      return "E" + errName.length + ":" + errName + "|" + errMsg.length + ":" + errMsg;
    }
  }

  return {
    bind(fn, name) {
      if (typeof fn !== "function") {
        throw new __Error("Function " + name + " not defined");
      }
      __target = fn;
    },
    runBatch(items) {
      let out = "";
      const count = items.length | 0;
      for (let i = 0; i < count; i++) {
        const item = items[i];
        out += __invokeOne(item[0], item[1]);
      }
      return out;
    },
    runOne(args, memIn) {
      return __invokeOne(args, memIn);
    },
  };
})();
`;

  const preludeScript = new vm.Script(preludeCode, { filename: "binoracle-prelude.js" });
  preludeScript.runInContext(ctx, { timeout: 100 });

  const initCode = `${candidateCode}\n;\n${rtIdent}.bind(typeof ${exportName} === "function" ? ${exportName} : undefined, ${JSON.stringify(exportName)});\n`;
  const initScript = new vm.Script(initCode, { filename: "candidate-init.js" });
  initScript.runInContext(ctx, { timeout: 250 });

  const callOne = (args: RawVal[], mem?: Uint8Array): RawVal => {
    const argsLit = `[${args.map(serializeValLiteral).join(",")}]`;
    const memLit = serializeMemLiteral(mem);
    const script = new vm.Script(`${rtIdent}.runOne(${argsLit},${memLit})`, {
      filename: "candidate-call.js",
    });
    const packed = script.runInContext(ctx, { timeout: 100 });
    if (typeof packed !== "string") {
      throw new Error("VM runner returned non-string frame");
    }
    const decoded = decodePackedResults(packed, mem !== undefined);
    const first = decoded[0];
    if (!first) {
      throw new Error("VM runner returned empty frame");
    }
    if (!first.ok) {
      throw makeTypedError(first.errorName, first.error ?? "Candidate threw error");
    }
    if (mem && first.mem) {
      mem.set(first.mem.subarray(0, mem.length), 0);
    }
    return first.value ?? 0;
  };

  const callBatch = (
    items: Array<{ args: RawVal[]; mem?: Uint8Array }>,
  ): CandidateBatchResult[] => {
    const hasAnyMem = items.some((it) => it.mem !== undefined);
    const itemsLit = items
      .map((it) => `[[${it.args.map(serializeValLiteral).join(",")}],${serializeMemLiteral(it.mem)}]`)
      .join(",");
    const script = new vm.Script(`${rtIdent}.runBatch([${itemsLit}])`, {
      filename: "candidate-batch.js",
    });
    const packed = script.runInContext(ctx, { timeout: 250 });
    if (typeof packed !== "string") {
      throw new Error("VM batch runner returned non-string frame");
    }
    return decodePackedResults(packed, hasAnyMem);
  };

  return { call: callOne, callBatch };
}

/**
 * Executes an opaque WebAssembly binary natively via V8 `WebAssembly.Instance`
 * against a lifted or AI-decompiled JavaScript candidate inside a hardened `node:vm`
 * sandbox (`codeGeneration: { strings: false, wasm: false }`, `microtaskMode: "afterEvaluate"`,
 * null-prototype context, immutable prelude bindings, primitive-only length-prefixed IPC)
 * across 1,000+ adversarial corner cases and fuzz vectors, with trap-equivalence verification,
 * batched execution, and QuickCheck-style counterexample shrinking.
 */
export function proveWasmEquivalence(options: ProveOptions): EquivalenceProof {
  return runOracleWithCompiler(options, compileCandidateInVm);
}
