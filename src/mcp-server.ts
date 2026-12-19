import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { createInterface } from "node:readline";
import { analyzeBinaryForensics } from "./forensics.js";
import { proveWasmEquivalence } from "./oracle.js";
import { decodeWasmModule } from "./wasm-decoder.js";
import { liftWasmFunction } from "./wasm-lifter.js";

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
      "Decode a WebAssembly binary from scratch, disassemble bytecode, detect algorithmic fingerprints, and symbolically lift functions to bit-exact JavaScript/TypeScript.",
    inputSchema: {
      type: "object",
      required: ["filePath"],
      properties: { filePath: { type: "string" } },
    },
  },
  {
    name: "prove_equivalence",
    description:
      "Run a 1,000-vector native V8 differential fuzzing oracle comparing an exported WASM binary function against a decompiled JavaScript candidate.",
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
        serverInfo: { name: "binoracle", version: "0.1.0" },
      },
    };
  }
  if (method === "ping") return { jsonrpc: "2.0", id, result: {} };
  if (method === "tools/list") return { jsonrpc: "2.0", id, result: { tools: TOOLS } };

  if (method === "tools/call") {
    const toolName = String(params?.name ?? "");
    const args = (params?.arguments ?? {}) as Record<string, unknown>;
    try {
      const filePath = resolve(String(args.filePath ?? ""));
      const bytes = new Uint8Array(readFileSync(filePath));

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
        const lifted = mod.functions.map((f) => liftWasmFunction(f));
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify({ exports: mod.exports, lifted }, null, 2) }] },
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
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let req: JsonRpcRequest;
    try {
      req = JSON.parse(trimmed) as JsonRpcRequest;
    } catch {
      process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })}\n`);
      return;
    }
    const resp = await handleBinoracleMcp(req);
    if (resp) process.stdout.write(`${JSON.stringify(resp)}\n`);
  });
}
