import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  analyzeBinaryForensics,
  assembleSingleExportWasm,
  buildWasmCfg,
  createWorkbenchServer,
  decodeWasmModule,
  diffWasmBinaries,
  getDemoChallenges,
  handleBinoracleMcp,
  liftWasmFunction,
  LlmCegisDriver,
  proveWasmEquivalence,
  renderCfgDot,
  renderCfgMermaid,
  renderCfgSvg,
  runCegisLoop,
  shrinkCounterexample,
} from "../src/index.js";

test("binary forensics classifies WASM, ELF64, and PE headers and flags high-entropy packed payloads", () => {
  const ch = getDemoChallenges()[0]!;
  const wasmReport = analyzeBinaryForensics(ch.wasmBytes);
  assert.equal(wasmReport.format, "WASM");
  assert.ok(wasmReport.sha256.length === 64);

  const elf = new Uint8Array(256);
  elf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0);
  elf[18] = 0x3e;
  const elfReport = analyzeBinaryForensics(elf);
  assert.equal(elfReport.format, "ELF64");
  assert.equal(elfReport.architecture, "x86_64");

  const packed = new Uint8Array(1024);
  for (let i = 0; i < packed.length; i++) packed[i] = i & 0xff;
  const pe = new Uint8Array(64 + packed.length);
  pe[0] = 0x4d;
  pe[1] = 0x5a;
  pe.set(packed, 64);
  const peReport = analyzeBinaryForensics(pe);
  assert.ok(peReport.overallEntropy > 7.5, `Expected high entropy > 7.5, got ${peReport.overallEntropy}`);
});

test("from-scratch WASM decoder + symbolic lifter proves 1,000/1,000 bit-exact equivalence across ALL 6 challenges (i32, i64 BigInt, Linear Memory)", () => {
  const challenges = getDemoChallenges();
  assert.equal(challenges.length, 6);

  for (const ch of challenges) {
    const mod = decodeWasmModule(ch.wasmBytes);
    assert.equal(mod.version, 1);
    assert.equal(mod.functions.length, 1);

    const lifted = liftWasmFunction(mod.functions[0]!);
    assert.equal(lifted.exportName, ch.exportName);
    assert.ok(lifted.fingerprints.length >= 1, `Expected fingerprint for ${ch.exportName}`);

    // 1. Symbolic lift MUST prove 1,000/1,000 bit-exact (including linear memory for xor_stream_crypt!)
    const liftProof = proveWasmEquivalence({
      wasmBytes: ch.wasmBytes,
      exportName: ch.exportName,
      paramTypes: lifted.paramTypes,
      candidateCode: lifted.sourceCode,
      vectorCount: 1000,
    });
    assert.equal(
      liftProof.equivalent,
      true,
      `Symbolic lift failed for ${ch.exportName}: ${JSON.stringify(liftProof.counterexamples)}`,
    );
    assert.equal(liftProof.passedVectors, liftProof.vectorsTested);
    if (ch.id === "xor-stream") {
      assert.equal(liftProof.usesMemory, true);
    }

    // 2. Naive buggy LLM decompilation MUST be caught with concrete counterexample(s)
    const buggyProof = proveWasmEquivalence({
      wasmBytes: ch.wasmBytes,
      exportName: ch.exportName,
      paramTypes: lifted.paramTypes,
      candidateCode: ch.naiveBuggyDecompilation,
      vectorCount: 1000,
    });
    assert.equal(buggyProof.equivalent, false, `Expected buggy LLM decompilation to fail for ${ch.exportName}`);
    assert.ok(buggyProof.counterexamples.length >= 1);
    if (ch.id === "xor-stream") {
      assert.ok(
        buggyProof.counterexamples.some((c) => c.memoryDivergence !== undefined),
        "Expected linear memory byte divergence detection on xor_stream_crypt",
      );
    }

    // 3. Repaired semantic decompilation MUST prove 1,000/1,000 bit-exact
    const repairedProof = proveWasmEquivalence({
      wasmBytes: ch.wasmBytes,
      exportName: ch.exportName,
      paramTypes: lifted.paramTypes,
      candidateCode: ch.repairedSemanticDecompilation,
      vectorCount: 1000,
    });
    assert.equal(repairedProof.equivalent, true, `Repaired candidate failed for ${ch.exportName}`);
  }
});

test("QuickCheck-style counterexample shrinker minimizes large failing inputs toward 0", () => {
  // Failing predicate: x > 100 -> exact binary search shrinks 987654321 to 101!
  const shrunk = shrinkCounterexample([987654321, -543219876], ["i32", "i32"], (vec) => Number(vec[0]) > 100);
  assert.equal(shrunk[0], 101);
  assert.equal(shrunk[1], 0, "Irrelevant parameter should shrink completely to 0");

  // i64 BigInt shrinking: exact binary search shrinks 2^63-1 to 1001n!
  const shrunk64 = shrinkCounterexample([0x7fffffffffffffffn], ["i64"], (vec) => (vec[0] as bigint) > 1000n);
  assert.equal(shrunk64[0], 1001n);
});

test("CFG analyzer builds Basic Blocks, Cyclomatic Complexity, and renders SVG, Mermaid, and Graphviz DOT", () => {
  const challenges = getDemoChallenges();
  const gcd = challenges.find((c) => c.id === "euclidean-gcd")!;
  const fee = challenges.find((c) => c.id === "fee-clamp")!;
  const xor = challenges.find((c) => c.id === "xor-stream")!;

  const gcdCfg = buildWasmCfg(decodeWasmModule(gcd.wasmBytes).functions[0]!);
  assert.equal(gcdCfg.loopCount, 1);
  assert.ok(gcdCfg.edges.some((e) => e.kind === "loop_back"));
  assert.ok(gcdCfg.cyclomaticComplexity >= 3);

  const feeCfg = buildWasmCfg(decodeWasmModule(fee.wasmBytes).functions[0]!);
  assert.equal(feeCfg.branchCount, 2);
  assert.ok(feeCfg.blocks.length >= 5);

  const xorCfg = buildWasmCfg(decodeWasmModule(xor.wasmBytes).functions[0]!);
  assert.equal(xorCfg.memoryOpCount, 2);

  const svg = renderCfgSvg(gcdCfg);
  assert.ok(svg.startsWith("<svg") && svg.includes("CFG: gcd_iter"));
  assert.ok(renderCfgMermaid(feeCfg).startsWith("flowchart TD"));
  assert.ok(renderCfgDot(xorCfg).includes('digraph "xor_stream_crypt"'));
});

test("BinDiff semantic binary differ distinguishes refactored equivalent binaries from divergent patches", () => {
  // v1: double(x) = x + x
  const v1 = assembleSingleExportWasm({
    exportName: "transform",
    paramTypes: ["i32"],
    resultType: "i32",
    bodyOpcodes: [0x20, 0x00, 0x20, 0x00, 0x6a], // local.get 0; local.get 0; i32.add
  });
  // v2 (refactored, semantically identical): transform(x) = x << 1
  const v2Equiv = assembleSingleExportWasm({
    exportName: "transform",
    paramTypes: ["i32"],
    resultType: "i32",
    bodyOpcodes: [0x20, 0x00, 0x41, 0x01, 0x74], // local.get 0; i32.const 1; i32.shl
  });
  // v3 (divergent patch): transform(x) = (x << 1) + 1
  const v3Div = assembleSingleExportWasm({
    exportName: "transform",
    paramTypes: ["i32"],
    resultType: "i32",
    bodyOpcodes: [0x20, 0x00, 0x41, 0x01, 0x74, 0x41, 0x01, 0x6a],
  });

  const eqDiff = diffWasmBinaries(v1, v2Equiv, 300);
  assert.equal(eqDiff.functions[0]?.status, "modified_equivalent");
  assert.equal(eqDiff.functions[0]?.semanticEquivalent, true);

  const divDiff = diffWasmBinaries(v1, v3Div, 300);
  assert.equal(divDiff.functions[0]?.status, "modified_divergent");
  assert.equal(divDiff.functions[0]?.semanticEquivalent, false);
  assert.ok(divDiff.functions[0]?.firstDivergence !== undefined);
});

test("CEGIS loop feeds Oracle counterexamples to Grok 4.7 endpoint and converges to 1,000/1,000 proof", async () => {
  const ch = getDemoChallenges().find((c) => c.id === "splitmix64")!;
  const mod = decodeWasmModule(ch.wasmBytes);
  const lifted = liftWasmFunction(mod.functions[0]!);

  let callCount = 0;
  let sawCounterexampleInPrompt = false;

  const mockGrok = createServer((req, res) => {
    let raw = "";
    req.on("data", (c: Buffer) => { raw += c.toString("utf8"); });
    req.on("end", () => {
      callCount += 1;
      if (raw.includes("ORACLE COUNTEREXAMPLES")) {
        sawCounterexampleInPrompt = true;
      }
      const reply = callCount === 1 ? ch.naiveBuggyDecompilation : ch.repairedSemanticDecompilation;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ choices: [{ message: { content: `\`\`\`js\n${reply}\n\`\`\`` } }] }));
    });
  });

  await new Promise<void>((resolve) => mockGrok.listen(0, "127.0.0.1", resolve));
  const addr = mockGrok.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;

  try {
    const driver = new LlmCegisDriver({
      provider: "grok",
      model: "grok-4.7",
      apiKey: "xai-test-key",
      baseUrl: `http://127.0.0.1:${port}/v1/chat/completions`,
    });
    const result = await runCegisLoop({
      wasmBytes: ch.wasmBytes,
      lifted,
      driver,
      maxIterations: 3,
      vectorCount: 500,
    });
    assert.equal(result.converged, true);
    assert.equal(result.totalIterations, 2);
    assert.equal(sawCounterexampleInPrompt, true);
    assert.equal(result.finalProof.equivalent, true);
  } finally {
    await new Promise<void>((resolve) => mockGrok.close(() => resolve()));
  }
});

test("Workbench HTTP UI (with custom .wasm upload + CFG SVG) and 5-tool MCP server work end-to-end", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "binoracle-mcp-"));
  const ch = getDemoChallenges()[0]!;
  const ch2 = getDemoChallenges()[1]!;
  const wasmPath = join(tmp, "fnv1a.wasm");
  const wasmPath2 = join(tmp, "arx.wasm");
  writeFileSync(wasmPath, ch.wasmBytes);
  writeFileSync(wasmPath2, ch2.wasmBytes);

  const server = createWorkbenchServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;

  try {
    // 1. MCP Server 5 tools
    const listResp = (await handleBinoracleMcp({ jsonrpc: "2.0", id: 1, method: "tools/list" })) as {
      result: { tools: Array<{ name: string }> };
    };
    assert.equal(listResp.result.tools.length, 5);

    const cfgResp = (await handleBinoracleMcp({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "build_wasm_cfg", arguments: { filePath: wasmPath } },
    })) as { result: { content: Array<{ text: string }> } };
    assert.ok(cfgResp.result.content[0]?.text.includes("flowchart TD"));

    const diffResp = (await handleBinoracleMcp({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "diff_wasm_binaries", arguments: { leftPath: wasmPath, rightPath: wasmPath2 } },
    })) as { result: { content: Array<{ text: string }> } };
    assert.ok(diffResp.result.content[0]?.text.includes("overallSimilarity"));

    // 2. Workbench UI HTTP API + Upload + CFG SVG
    const htmlRes = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(html.includes("BIN<span>ORACLE</span> v0.2"));

    const listRes = await fetch(`http://127.0.0.1:${port}/api/challenges`);
    const list = (await listRes.json()) as Array<{ id: string }>;
    assert.equal(list.length, 6);

    const detailRes = await fetch(`http://127.0.0.1:${port}/api/challenge?id=xor-stream`);
    const detail = (await detailRes.json()) as { cfgSvg: string; liftedProof: { equivalent: boolean; usesMemory: boolean } };
    assert.ok(detail.cfgSvg.includes("<svg"));
    assert.equal(detail.liftedProof.equivalent, true);
    assert.equal(detail.liftedProof.usesMemory, true);

    const uploadRes = await fetch(`http://127.0.0.1:${port}/api/upload`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        fileName: "custom_fnv.wasm",
        wasmBase64: Buffer.from(ch.wasmBytes).toString("base64"),
      }),
    });
    assert.equal(uploadRes.status, 200);
    const uploaded = (await uploadRes.json()) as { isCustom: boolean; liftedProof: { equivalent: boolean } };
    assert.equal(uploaded.isCustom, true);
    assert.equal(uploaded.liftedProof.equivalent, true);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(tmp, { recursive: true, force: true });
  }
});
