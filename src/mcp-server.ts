import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { createInterface } from "node:readline";
import { diffWasmBinaries } from "./binary-diff.js";
import { buildWasmCfg, renderCfgMermaid } from "./cfg.js";
import { analyzeBinaryForensics } from "./forensics.js";
import { proveWasmEquivalence } from "./oracle.js";
import { decodeWasmModule } from "./wasm-decoder.js";
import { liftWasmFunction } from "./wasm-lifter.js";

const MAX_MCP_FILE_BYTES = 10 * 1024 * 1024; // 10MB cap

function readFileCapped(filePath: string): Uint8Array {
  const resolved = resolve(filePath);
  const st = statSync(resolved);
  if (!st.isFile()) {
    throw new Error(`Path is not a regular file: ${resolved}`);
  }
  if (st.size > MAX_MCP_FILE_BYTES) {
    throw new Error(`File exceeds maximum allowed size (${MAX_MCP_FILE_BYTES} bytes): ${st.size} bytes`);
  }
  return new Uint8Array(readFileSync(resolved));
}

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const TOOLS = [
  {
    name: "inspect_binary",
    description:
      "Analyze any PE (.exe/.dll), ELF, Mach-O, or WASM binary: format, architecture, section Shannon entropy (packed/encrypted detection), strings, and hex preview.",
    inputSchema: {
      type: "object",
      required: ["filePath"],
      properties: { filePath: { type: "string" } },
    },
  },
  {
    name: "disassemble_and_lift_wasm",
    description:
      "Decode a WebAssembly 1.0 binary from scratch (i32/i64/f32/f64/linear memory), disassemble bytecode, detect algorithmic fingerprints, and symbolically lift functions to bit-exact JavaScript.",
    inputSchema: {
      type: "object",
      required: ["filePath"],
      properties: { filePath: { type: "string" } },
    },
  },
  {
    name: "prove_equivalence",
    description:
      "Run a 1,000-vector native V8 differential fuzzing oracle (with QuickCheck counterexample shrinking and linear-memory verification) comparing an exported WASM function against a JS candidate.",
    inputSchema: {
      type: "object",
      required: ["filePath", "exportName", "candidateCode"],
      properties: {
        filePath: { type: "string" },
        exportName: { type: "string" },
        candidateCode: { type: "string" },
        vectorCount: { type: "number" },
      },
    },
  },
  {
    name: "build_wasm_cfg",
    description:
      "Build a Basic-Block Control-Flow Graph (CFG) with McCabe cyclomatic complexity, loop/branch/memory counts, and Mermaid flowchart output for a WebAssembly function.",
    inputSchema: {
      type: "object",
      required: ["filePath"],
      properties: {
        filePath: { type: "string" },
        exportName: { type: "string" },
      },
    },
  },
  {
    name: "diff_wasm_binaries",
    description:
      "Perform BinDiff-style structural opcode similarity + native V8 semantic differential equivalence comparison between two WebAssembly binaries.",
    inputSchema: {
      type: "object",
      required: ["leftPath", "rightPath"],
      properties: {
        leftPath: { type: "string" },
        rightPath: { type: "string" },
        vectorCount: { type: "number" },
      },
    },
  },
];

export async function handleBinoracleMcp(req: JsonRpcRequest): Promise<Record<string, unknown> | null> {
  const { id, method, params } = req;
  if (method === "notifications/initialized" || method === "notifications/cancelled") return null;
  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "binoracle", version: "0.3.0" },
      },
    };
  }
  if (method === "ping") return { jsonrpc: "2.0", id, result: {} };
  if (method === "tools/list") return { jsonrpc: "2.0", id, result: { tools: TOOLS } };

  if (method === "tools/call") {
    const toolName = String(params?.name ?? "");
    const args = (params?.arguments ?? {}) as Record<string, unknown>;
    try {
      if (toolName === "diff_wasm_binaries") {
        const leftBytes = readFileCapped(String(args.leftPath ?? ""));
        const rightBytes = readFileCapped(String(args.rightPath ?? ""));
        const vecs = typeof args.vectorCount === "number" ? args.vectorCount : 500;
        const report = diffWasmBinaries(leftBytes, rightBytes, vecs);
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] },
        };
      }

      const bytes = readFileCapped(String(args.filePath ?? ""));

      if (toolName === "inspect_binary") {
        const forensics = analyzeBinaryForensics(bytes);
        if (forensics.format === "WASM") {
          forensics.sections = decodeWasmModule(bytes).sections;
        }
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(forensics, null, 2) }] },
        };
      }

      if (toolName === "disassemble_and_lift_wasm") {
        const mod = decodeWasmModule(bytes);
        const lifted = mod.functions.map((f) => liftWasmFunction(f, mod));
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify({ exports: mod.exports, lifted }, null, 2) }] },
        };
      }

      if (toolName === "build_wasm_cfg") {
        const mod = decodeWasmModule(bytes);
        const exportName = typeof args.exportName === "string" ? args.exportName : undefined;
        const fn = exportName ? mod.functions.find((f) => f.exportName === exportName) : mod.functions[0];
        if (!fn) throw new Error("Target WASM function not found.");
        const cfg = buildWasmCfg(fn);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify({ cfg, mermaid: renderCfgMermaid(cfg) }, null, 2) }],
          },
        };
      }

      if (toolName === "prove_equivalence") {
        const exportName = String(args.exportName ?? "");
        const mod = decodeWasmModule(bytes);
        const fn = mod.functions.find((f) => f.exportName === exportName);
        if (!fn) throw new Error(`Exported function "${exportName}" not found.`);
        const proof = proveWasmEquivalence({
          wasmBytes: bytes,
          exportName,
          paramCount: fn.signature.params.length,
          paramTypes: fn.signature.params,
          candidateCode: String(args.candidateCode ?? ""),
          vectorCount: typeof args.vectorCount === "number" ? args.vectorCount : 1000,
        });
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(proof, null, 2) }] },
        };
      }

      return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: `binoracle error: ${err instanceof Error ? err.message : String(err)}` }],
        },
      };
    }
  }

  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
}

export function startBinoracleMcp(): void {
  process.on("unhandledRejection", (reason) => {
    process.stderr.write(
      `binoracle mcp unhandled rejection: ${reason instanceof Error ? reason.message : String(reason)}\n`,
    );
  });

  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line) => {
    void (async () => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let req: JsonRpcRequest;
      try {
        req = JSON.parse(trimmed) as JsonRpcRequest;
      } catch {
        process.stdout.write(
          `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })}\n`,
        );
        return;
      }
      try {
        const resp = await handleBinoracleMcp(req);
        if (resp) process.stdout.write(`${JSON.stringify(resp)}\n`);
      } catch (err) {
        process.stdout.write(
          `${JSON.stringify({
            jsonrpc: "2.0",
            id: req.id ?? null,
            error: { code: -32603, message: err instanceof Error ? err.message : String(err) },
          })}\n`,
        );
      }
    })();
  });
}
