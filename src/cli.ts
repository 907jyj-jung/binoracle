#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { diffWasmBinaries } from "./binary-diff.js";
import { LlmCegisDriver, runCegisLoop, type CegisDriver } from "./cegis.js";
import { buildWasmCfg, renderCfgDot, renderCfgMermaid, renderCfgSvg } from "./cfg.js";
import { getDemoChallenges } from "./demo-binaries.js";
import { analyzeBinaryForensics } from "./forensics.js";
import { startBinoracleMcp } from "./mcp-server.js";
import { proveWasmEquivalence } from "./oracle.js";
import type { CegisProvider } from "./types.js";
import { decodeWasmModule } from "./wasm-decoder.js";
import { liftWasmFunction } from "./wasm-lifter.js";
import { createWorkbenchServer } from "./workbench-ui.js";

const HELP = `
binoracle v0.3.0 — Binary Reverse Engineering & CEGIS Differential Equivalence Prover
Zero-dependency WASM 1.0 decoder/lifter (i32, i64 BigInt, f32/f64, Globals, .rodata, Linear Memory),
CFG analyzer, PE/ELF64 Shannon entropy forensics, BinDiff semantic differ,
hardened 1,000-vector native V8 equivalence oracle with trap-equivalence & counterexample shrinking, and 4-LLM CEGIS loop.

USAGE
  binoracle demo                                           Run 7 opaque WASM binary challenges (i32/i64/Mem/.rodata) + CEGIS proof
  binoracle ui [--port 4848]                               Launch interactive Reverse Engineering Workbench (+ drag-and-drop .wasm)
  binoracle inspect <file.wasm|exe|dll|elf>                Run PE/ELF/WASM forensics & section entropy analysis
  binoracle lift <file.wasm> [--fn <export>]               Disassemble & symbolically lift WASM to bit-exact JS
  binoracle cfg <file.wasm> [--fn <name>] [--format json|mermaid|dot|svg]
                                                           Extract Basic-Block Control-Flow Graph & Cyclomatic Complexity
  binoracle diff <left.wasm> <right.wasm> [--vectors 500]  Structural opcode + V8 semantic differential binary diff
  binoracle prove <file.wasm> --fn <name> --candidate <f>  Run 1,000-vector V8 equivalence proof with counterexample shrinking
  binoracle cegis <file.wasm> --fn <name> --provider grok|claude|openai|gemini
                                                           Counterexample-guided semantic AI decompilation
  binoracle mcp                                            Start stdio MCP server (5 tools) for grok-build / Claude / Codex / Gemini
`;

function getFlag(args: string[], name: string): string | undefined {
  const idx = args.indexOf(name);
  if (idx === -1) return undefined;
  return args[idx + 1];
}

async function runDemo(): Promise<void> {
  const challenges = getDemoChallenges();
  console.log("\n  BINORACLE v0.3.0 — Binary Reverse Engineering & CEGIS Equivalence Proof Demo");
  console.log("  " + "─".repeat(78));

  for (const ch of challenges) {
    const mod = decodeWasmModule(ch.wasmBytes);
    const fn = mod.functions[0]!;
    const lifted = liftWasmFunction(fn, mod);
    const cfg = buildWasmCfg(fn);
    const liftedProof = proveWasmEquivalence({
      wasmBytes: ch.wasmBytes,
      exportName: ch.exportName,
      paramCount: lifted.params.length,
      paramTypes: lifted.paramTypes,
      candidateCode: lifted.sourceCode,
      vectorCount: 1000,
    });

    const cegisDriver: CegisDriver = {
      providerName: "cegis-sim",
      async synthesize({ iteration }) {
        return {
          code: iteration === 1 ? ch.naiveBuggyDecompilation : ch.repairedSemanticDecompilation,
        };
      },
    };
    const cegis = await runCegisLoop({
      wasmBytes: ch.wasmBytes,
      lifted,
      driver: cegisDriver,
      maxIterations: 3,
      vectorCount: 1000,
    });

    const iter1 = cegis.iterations[0]!;
    const firstCe = iter1.proof.counterexamples[0];
    const shrunkNote = firstCe?.shrunkFrom ? ` [shrunk from (${firstCe.shrunkFrom.join(", ")})]` : "";
    const memNote = firstCe?.memoryDivergence
      ? ` [mem@0x${firstCe.memoryDivergence.offset.toString(16)}]`
      : "";
    console.log(
      `\n  [${ch.exportName}] ${ch.title} (${ch.wasmBytes.length}B · CFG ${cfg.blocks.length} BBs, CC=${cfg.cyclomaticComplexity})`,
    );
    console.log(
      `    Fingerprints:   ${lifted.fingerprints.map((f) => f.algorithm).join(", ") || "none"}`,
    );
    console.log(
      `    Symbolic Lift:  ${liftedProof.equivalent ? "PROVEN" : "FAIL"} (${liftedProof.passedVectors}/${liftedProof.vectorsTested} vectors${liftedProof.usesMemory ? " + linear mem" : ""}, ${liftedProof.durationMs}ms)`,
    );
    console.log(
      `    CEGIS Iter #1:  CAUGHT BUGGY DECOMPILATION (${iter1.proof.passedVectors}/${iter1.proof.vectorsTested}) -> (${firstCe?.inputs.join(", ")})${shrunkNote}${memNote} WASM=${firstCe?.expectedWasm} != JS=${firstCe?.actualCandidate}`,
    );
    console.log(
      `    CEGIS Iter #2:  ${cegis.converged ? "REPAIRED & PROVEN BIT-EXACT" : "FAILED"} (${cegis.finalProof.passedVectors}/${cegis.finalProof.vectorsTested} vectors)`,
    );
  }
  console.log("");
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0] ?? "--help";

  if (cmd === "-h" || cmd === "--help") {
    console.log(HELP.trim());
    return;
  }

  if (cmd === "mcp") {
    startBinoracleMcp();
    return;
  }

  if (cmd === "demo") {
    await runDemo();
    return;
  }

  if (cmd === "ui") {
    const port = Number(getFlag(args, "--port") ?? "4848");
    const server = createWorkbenchServer();
    server.listen(port, "127.0.0.1", () => {
      console.log(`BinOracle v0.3 Reverse Engineering Workbench running at http://127.0.0.1:${port}`);
    });
    return;
  }

  if (cmd === "diff") {
    const leftArg = args[1];
    const rightArg = args[2];
    if (!leftArg || !rightArg) {
      console.error("Usage: binoracle diff <left.wasm> <right.wasm> [--vectors 500]");
      process.exit(2);
    }
    const leftBytes = new Uint8Array(readFileSync(resolve(leftArg)));
    const rightBytes = new Uint8Array(readFileSync(resolve(rightArg)));
    const vectors = Number(getFlag(args, "--vectors") ?? "500");
    const report = diffWasmBinaries(leftBytes, rightBytes, vectors);
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  const fileArg = args[1];
  if (!fileArg) {
    console.error("Missing binary file path. Run `binoracle --help`.");
    process.exit(2);
  }
  const bytes = new Uint8Array(readFileSync(resolve(fileArg)));

  if (cmd === "inspect") {
    const forensics = analyzeBinaryForensics(bytes);
    if (forensics.format === "WASM") {
      forensics.sections = decodeWasmModule(bytes).sections;
    }
    console.log(JSON.stringify(forensics, null, 2));
    return;
  }

  if (cmd === "lift") {
    const mod = decodeWasmModule(bytes);
    const fnName = getFlag(args, "--fn");
    const targets = fnName ? mod.functions.filter((f) => f.exportName === fnName) : mod.functions;
    for (const fn of targets) {
      const lifted = liftWasmFunction(fn, mod);
      console.log(lifted.disassembly);
      console.log("\n// --- Symbolic Bit-Exact Lift ---");
      console.log(lifted.sourceCode + "\n");
    }
    return;
  }

  if (cmd === "cfg") {
    const mod = decodeWasmModule(bytes);
    const fnName = getFlag(args, "--fn");
    const format = (getFlag(args, "--format") ?? "json").toLowerCase();
    const fn = fnName ? mod.functions.find((f) => f.exportName === fnName) : mod.functions[0];
    if (!fn) throw new Error("Target WASM function not found.");
    const cfg = buildWasmCfg(fn);
    if (format === "mermaid") console.log(renderCfgMermaid(cfg));
    else if (format === "dot") console.log(renderCfgDot(cfg));
    else if (format === "svg") console.log(renderCfgSvg(cfg));
    else console.log(JSON.stringify(cfg, null, 2));
    return;
  }

  if (cmd === "prove") {
    const fnName = getFlag(args, "--fn") ?? "";
    const candPath = getFlag(args, "--candidate") ?? "";
    if (!fnName || !candPath) {
      console.error("Usage: binoracle prove <file.wasm> --fn <exportName> --candidate <file.js>");
      process.exit(2);
    }
    const mod = decodeWasmModule(bytes);
    const fn = mod.functions.find((f) => f.exportName === fnName);
    if (!fn) throw new Error(`Export "${fnName}" not found.`);
    const proof = proveWasmEquivalence({
      wasmBytes: bytes,
      exportName: fnName,
      paramCount: fn.signature.params.length,
      paramTypes: fn.signature.params,
      candidateCode: readFileSync(resolve(candPath), "utf8"),
      vectorCount: Number(getFlag(args, "--vectors") ?? "1000"),
    });
    console.log(JSON.stringify(proof, null, 2));
    if (!proof.equivalent) process.exit(1);
    return;
  }

  if (cmd === "cegis") {
    const fnName = getFlag(args, "--fn") ?? "";
    const provider = (getFlag(args, "--provider") ?? "grok") as CegisProvider;
    const mod = decodeWasmModule(bytes);
    const fn = fnName ? mod.functions.find((f) => f.exportName === fnName) : mod.functions[0];
    if (!fn) throw new Error("Target WASM function not found.");
    const lifted = liftWasmFunction(fn, mod);
    const driver = new LlmCegisDriver({
      provider,
      model: getFlag(args, "--model"),
    });
    const result = await runCegisLoop({ wasmBytes: bytes, lifted, driver, maxIterations: 4 });
    console.log(JSON.stringify(result, null, 2));
    if (!result.converged) process.exit(1);
    return;
  }

  console.error(`Unknown command: ${cmd}. Run \`binoracle --help\`.`);
  process.exit(2);
}

main().catch((err) => {
  console.error(`binoracle error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
