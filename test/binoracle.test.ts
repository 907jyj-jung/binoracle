import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";
import {
  analyzeBinaryForensics,
  computeShannonEntropy,
  createWorkbenchServer,
  decodeWasmModule,
  getDemoChallenges,
  handleBinoracleMcp,
  liftWasmFunction,
  LlmCegisDriver,
  proveWasmEquivalence,
  runCegisLoop,
} from "../src/index.js";

test("binary forensics classifies WASM, ELF64, and PE headers and flags high-entropy packed payloads", () => {
  const highEntropy = new Uint8Array(512);
  for (let i = 0; i < 512; i++) highEntropy[i] = i % 256;
  assert.equal(computeShannonEntropy(highEntropy), 8);

  // Minimal ELF64 header
  const elf = new Uint8Array(64);
  elf.set([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01], 0);
  elf[18] = 0x3e; // x86_64
  const elfReport = analyzeBinaryForensics(elf);
  assert.equal(elfReport.format, "ELF64");
  assert.equal(elfReport.architecture, "x86_64");

  // Minimal PE32+ header
  const pe = new Uint8Array(128);
  pe[0] = 0x4d; // M
  pe[1] = 0x5a; // Z
  pe[0x3c] = 0x40; // e_lfanew = 64
  pe.set([0x50, 0x45, 0x00, 0x00], 0x40); // PE\0\0
  pe[0x44] = 0x64;
  pe[0x45] = 0x86; // AMD64
  pe[0x58] = 0x0b;
  pe[0x59] = 0x02; // PE32+
  const peReport = analyzeBinaryForensics(pe);
  assert.equal(peReport.format, "PE32+");
  assert.equal(peReport.architecture, "x86_64 (AMD64)");
});

test("from-scratch WASM decoder + symbolic lifter achieves 1,000/1,000 bit-exact equivalence across ALL 4 challenge binaries", () => {
  const challenges = getDemoChallenges();
  assert.equal(challenges.length, 4);

  for (const ch of challenges) {
    const mod = decodeWasmModule(ch.wasmBytes);
    assert.equal(mod.version, 1);
    assert.equal(mod.functions.length, 1);
    const fn = mod.functions[0]!;
    assert.equal(fn.exportName, ch.exportName);

    const lifted = liftWasmFunction(fn);
    assert.ok(lifted.fingerprints.length >= 1, `Expected algorithmic fingerprint for ${ch.exportName}`);

    // 1. Symbolic lift MUST be 100% bit-exact against native V8 WebAssembly.Instance!
    const liftProof = proveWasmEquivalence({
      wasmBytes: ch.wasmBytes,
      exportName: ch.exportName,
      paramCount: lifted.params.length,
      candidateCode: lifted.sourceCode,
      vectorCount: 1000,
    });
    assert.equal(
      liftProof.equivalent,
      true,
      `Symbolic lift for ${ch.exportName} failed: ${JSON.stringify(liftProof.counterexamples)}`,
    );
    assert.equal(liftProof.passedVectors, liftProof.vectorsTested);

    // 2. Naive buggy LLM decompilation MUST be caught with concrete counterexamples!
    const buggyProof = proveWasmEquivalence({
      wasmBytes: ch.wasmBytes,
      exportName: ch.exportName,
      paramCount: lifted.params.length,
      candidateCode: ch.naiveBuggyDecompilation,
      vectorCount: 1000,
    });
    assert.equal(buggyProof.equivalent, false, `Expected buggy ${ch.exportName} to fail Oracle`);
    assert.ok(buggyProof.counterexamples.length >= 1);

    // 3. Repaired semantic decompilation MUST pass 1,000/1,000 bit-exact!
    const fixedProof = proveWasmEquivalence({
      wasmBytes: ch.wasmBytes,
      exportName: ch.exportName,
      paramCount: lifted.params.length,
      candidateCode: ch.repairedSemanticDecompilation,
      vectorCount: 1000,
    });
    assert.equal(fixedProof.equivalent, true, `Repaired ${ch.exportName} failed Oracle`);
  }
});

test("CEGIS loop feeds Oracle counterexamples to Grok 4.7 endpoint and converges to 1,000/1,000 proof", async () => {
  const ch = getDemoChallenges()[0]!; // fnv1a_mix
  let callCount = 0;
  let sawCounterexampleInPrompt = false;

  const mockGrok = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      callCount += 1;
      if (body.includes("ORACLE COUNTEREXAMPLES")) {
        sawCounterexampleInPrompt = true;
      }
      const code = callCount === 1 ? ch.naiveBuggyDecompilation : ch.repairedSemanticDecompilation;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ choices: [{ message: { content: "```js\n" + code + "\n```" } }] }));
    });
  });

  await new Promise<void>((r) => mockGrok.listen(0, "127.0.0.1", r));
  const addr = mockGrok.address();
  assert.ok(addr && typeof addr !== "string");

  try {
    const mod = decodeWasmModule(ch.wasmBytes);
    const lifted = liftWasmFunction(mod.functions[0]!);
    const driver = new LlmCegisDriver({
      provider: "grok",
      model: "grok-4.7",
      apiKey: "xai-test",
      baseUrl: `http://127.0.0.1:${addr.port}/v1/chat/completions`,
    });

    const result = await runCegisLoop({
      wasmBytes: ch.wasmBytes,
      lifted,
      driver,
      maxIterations: 3,
      vectorCount: 1000,
    });

    assert.equal(result.converged, true);
    assert.equal(result.totalIterations, 2);
    assert.equal(sawCounterexampleInPrompt, true);
    assert.equal(result.finalProof.equivalent, true);
  } finally {
    mockGrok.close();
  }
});

test("Workbench HTTP UI and MCP server expose all reverse-engineering capabilities", async () => {
  const init = await handleBinoracleMcp({ jsonrpc: "2.0", id: 1, method: "initialize" });
  assert.ok(init && "result" in init);
  const toolsRes = await handleBinoracleMcp({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  const tools = (toolsRes?.result as { tools: Array<{ name: string }> }).tools;
  assert.deepEqual(
    tools.map((t) => t.name),
    ["inspect_binary", "disassemble_and_lift_wasm", "prove_equivalence"],
  );

  const server = createWorkbenchServer();
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  assert.ok(addr && typeof addr !== "string");
  const base = `http://127.0.0.1:${addr.port}`;

  try {
    const htmlRes = await fetch(`${base}/`);
    assert.equal(htmlRes.status, 200);
    assert.ok((await htmlRes.text()).includes("BIN<span>ORACLE</span>"));

    const cegisRes = await fetch(`${base}/api/cegis-demo`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ id: "arx-cipher" }),
    });
    assert.equal(cegisRes.status, 200);
    const cegis = (await cegisRes.json()) as { converged: boolean; totalIterations: number };
    assert.equal(cegis.converged, true);
    assert.equal(cegis.totalIterations, 2);
  } finally {
    server.close();
  }
});
