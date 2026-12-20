import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  analyzeBinaryForensics,
  assembleSingleExportWasm,
  buildWasmCfg,
  computeSha256Hex,
  createWorkbenchServer,
  decodeWasmModule,
  diffWasmBinaries,
  getDemoChallenges,
  handleBinoracleMcp,
  liftWasmFunction,
  LlmCegisDriver,
  proveWasmEquivalence,
  proveWasmEquivalenceBrowser,
  renderCfgDot,
  renderCfgMermaid,
  renderCfgSvg,
  runCegisLoop,
  shrinkCounterexample,
} from "../src/index.js";
import { generateTypedVectors } from "../src/browser-oracle.js";
import { isSafeJsIdent, sanitizeJsIdent } from "../src/wasm-lifter.js";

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

test("from-scratch WASM decoder + symbolic lifter proves 1,000/1,000 bit-exact equivalence across ALL 7 challenges (i32, i64 BigInt, Linear Memory, Globals + .rodata)", () => {
  const challenges = getDemoChallenges();
  assert.equal(challenges.length, 7);

  for (const ch of challenges) {
    const mod = decodeWasmModule(ch.wasmBytes);
    assert.equal(mod.version, 1);
    assert.equal(mod.functions.length, 1);

    const lifted = liftWasmFunction(mod.functions[0]!, mod);
    assert.equal(lifted.exportName, ch.exportName);
    assert.ok(lifted.fingerprints.length >= 1, `Expected fingerprint for ${ch.exportName}`);

    // 1. Symbolic lift MUST prove 1,000/1,000 bit-exact (including linear memory & .rodata!)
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
    if (ch.id === "xor-stream" || ch.id === "sbox-rodata") {
      assert.equal(liftProof.usesMemory, true);
    }
    if (ch.id === "sbox-rodata") {
      assert.equal(mod.globals.length, 2);
      assert.equal(mod.globals[0]?.initValue, 0x200);
      assert.equal(mod.globals[1]?.initValue, 0x5a);
      assert.equal(mod.dataSegments.length, 1);
      assert.equal(mod.dataSegments[0]?.offset, 0x200);
      assert.equal(mod.dataSegments[0]?.bytes.length, 16);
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
    if (ch.id === "xor-stream" || ch.id === "sbox-rodata") {
      assert.ok(
        buggyProof.counterexamples.some((c) => c.memoryDivergence !== undefined),
        `Expected linear memory byte divergence detection on ${ch.exportName}`,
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
    assert.ok(html.includes("BIN<span>ORACLE</span> v0.3"));

    const listRes = await fetch(`http://127.0.0.1:${port}/api/challenges`);
    const list = (await listRes.json()) as Array<{ id: string }>;
    assert.equal(list.length, 7);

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

// ============================================================================
// v0.3.0 Security & Soundness Regression Tests (P0 #1 - #6)
// ============================================================================

test("P0 #1a: node:vm sandbox BLOCKS Math.constructor.constructor & host RCE payloads", () => {
  const ch = getDemoChallenges()[0]!; // fnv1a_mix(a, b)
  const memCh = getDemoChallenges().find((c) => c.id === "xor-stream")!;

  const payloads = [
    `function fnv1a_mix(a, b) { return Math.constructor.constructor("return process.pid")(); }`,
    `function fnv1a_mix(a, b) { return new Function("return process.pid")(); }`,
    `function fnv1a_mix(a, b) { return eval("1 + 1"); }`,
    `function fnv1a_mix(a, b) { return Uint8Array.constructor.constructor("return process.pid")(); }`,
    `function fnv1a_mix(a, b) { return (function(){}).constructor("return process.pid")(); }`,
  ];

  for (const payload of payloads) {
    const proof = proveWasmEquivalence({
      wasmBytes: ch.wasmBytes,
      exportName: "fnv1a_mix",
      candidateCode: payload,
      vectorCount: 10,
    });
    assert.equal(proof.equivalent, false, `Escape payload must fail: ${payload}`);
    assert.ok(proof.counterexamples.length >= 1);
    const actual = String(proof.counterexamples[0]?.actualCandidate ?? "");
    assert.ok(
      actual.includes("Code generation from strings disallowed"),
      `Expected EvalError code generation block, got: ${actual}`,
    );
  }

  // Also test escape via linear-memory Uint8Array argument (must be VM-realm Uint8Array, not host!)
  const memPayload = `function xor_stream_crypt(p, l, k, mem) { return mem.constructor.constructor("return process.pid")(); }`;
  const memProof = proveWasmEquivalence({
    wasmBytes: memCh.wasmBytes,
    exportName: "xor_stream_crypt",
    candidateCode: memPayload,
    vectorCount: 10,
  });
  assert.equal(memProof.equivalent, false);
  assert.ok(
    String(memProof.counterexamples[0]?.actualCandidate ?? "").includes(
      "Code generation from strings disallowed",
    ),
    `Expected VM-realm mem escape block, got: ${memProof.counterexamples[0]?.actualCandidate}`,
  );
});

test("P0 #1b: Workbench HTTP server rejects cross-origin CSRF POST /api/prove with HTTP 403 and wrong Content-Type with 415", async () => {
  const server = createWorkbenchServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;

  try {
    // Cross-origin CSRF attack -> MUST be rejected with HTTP 403
    const csrfRes = await fetch(`http://127.0.0.1:${port}/api/prove`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://evil.example.com",
      },
      body: JSON.stringify({ id: "fnv1a-hash", code: "function fnv1a_mix(a,b){return 0;}" }),
    });
    assert.equal(csrfRes.status, 403);

    // Wrong local port Origin -> MUST be rejected with HTTP 403
    const wrongPortRes = await fetch(`http://127.0.0.1:${port}/api/prove`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: `http://127.0.0.1:${port === 9999 ? 9998 : 9999}`,
      },
      body: JSON.stringify({ id: "fnv1a-hash", code: "function fnv1a_mix(a,b){return 0;}" }),
    });
    assert.equal(wrongPortRes.status, 403);

    // Non-JSON simple CSRF Content-Type -> MUST be rejected with HTTP 415
    const badCtRes = await fetch(`http://127.0.0.1:${port}/api/prove`, {
      method: "POST",
      headers: { "content-type": "text/plain" },
      body: JSON.stringify({ id: "fnv1a-hash", code: "function fnv1a_mix(a,b){return 0;}" }),
    });
    assert.equal(badCtRes.status, 415);

    // Legitimate same-origin loopback request -> MUST succeed with HTTP 200
    const okRes = await fetch(`http://127.0.0.1:${port}/api/prove`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: `http://127.0.0.1:${port}`,
      },
      body: JSON.stringify({
        id: "fnv1a-hash",
        code: "function fnv1a_mix(h, b) { return Math.imul((h | 0) ^ (b & 0xff), 16777619); }",
      }),
    });
    assert.equal(okRes.status, 200);
    const proof = (await okRes.json()) as { equivalent: boolean };
    assert.equal(proof.equivalent, true);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("P0 #4: WASM lifter fixes use-after-mutation local aliasing AND memory read-before-store aliasing", () => {
  // Exact regression sequence: local.get 0; i32.const 99; local.set 0; local.get 0; i32.add
  // Must compute (old_p0 + 99) | 0, NOT (99 + 99) = 198!
  const aliasWasm = assembleSingleExportWasm({
    exportName: "alias_add",
    paramTypes: ["i32"],
    resultType: "i32",
    bodyOpcodes: [
      0x20, 0x00, // local.get 0
      0x41, 0xe3, 0x00, // i32.const 99 (signed LEB128: 99 = 0x63 -> bit 6 set -> 0xe3 0x00)
      0x21, 0x00, // local.set 0
      0x20, 0x00, // local.get 0
      0x6a, // i32.add
    ],
  });

  const mod = decodeWasmModule(aliasWasm);
  const lifted = liftWasmFunction(mod.functions[0]!, mod);
  assert.ok(
    lifted.sourceCode.includes("const __s"),
    `Expected temporary materialization in lifted code:\n${lifted.sourceCode}`,
  );

  const proof = proveWasmEquivalence({
    wasmBytes: aliasWasm,
    exportName: "alias_add",
    candidateCode: lifted.sourceCode,
    vectorCount: 1000,
  });
  assert.equal(proof.equivalent, true, `Aliasing lift failed: ${JSON.stringify(proof.counterexamples)}`);

  // Memory read-before-store aliasing:
  // load mem[p0 & 255], overwrite mem[p0 & 255] = 0, then add 7 to the OLD loaded byte!
  const memAliasWasm = assembleSingleExportWasm({
    exportName: "mem_alias",
    paramTypes: ["i32"],
    resultType: "i32",
    memoryPages: 1,
    bodyOpcodes: [
      0x20, 0x00, 0x41, 0xff, 0x01, 0x71, 0x21, 0x00, // p0 &= 255
      0x20, 0x00, 0x2d, 0x00, 0x00, // push mem[p0]
      0x20, 0x00, 0x41, 0x00, 0x3a, 0x00, 0x00, // mem[p0] = 0
      0x41, 0x07, 0x6a, // old_mem_byte + 7
    ],
  });
  const memMod = decodeWasmModule(memAliasWasm);
  const memLifted = liftWasmFunction(memMod.functions[0]!, memMod);
  const memProof = proveWasmEquivalence({
    wasmBytes: memAliasWasm,
    exportName: "mem_alias",
    candidateCode: memLifted.sourceCode,
    vectorCount: 500,
  });
  assert.equal(memProof.equivalent, true, `Memory aliasing lift failed: ${JSON.stringify(memProof.counterexamples)}`);
});

test("P0 #5: Oracle & Browser Oracle catch trap divergence (WASM traps on / 0, buggy JS returns 0) and prove trap-exact lift", () => {
  const divWasm = assembleSingleExportWasm({
    exportName: "safe_div",
    paramTypes: ["i32", "i32"],
    resultType: "i32",
    bodyOpcodes: [0x20, 0x00, 0x20, 0x01, 0x6d], // i32.div_s(a, b)
  });

  const buggyJs = `function safe_div(a, b) { return b === 0 ? 0 : (Math.trunc((a | 0) / (b | 0)) | 0); }`;
  const buggyProof = proveWasmEquivalence({
    wasmBytes: divWasm,
    exportName: "safe_div",
    candidateCode: buggyJs,
    vectorCount: 200,
  });
  assert.equal(buggyProof.equivalent, false, "Buggy non-trapping JS must NOT be proven equivalent");
  assert.ok(
    buggyProof.counterexamples.some((c) => String(c.expectedWasm).startsWith("TRAP")),
    `Expected TRAP counterexample, got: ${JSON.stringify(buggyProof.counterexamples)}`,
  );

  // Symbolically lifted code (with divS32 trap helper) MUST prove 100% equivalent on BOTH Node VM and Browser oracles!
  const mod = decodeWasmModule(divWasm);
  const lifted = liftWasmFunction(mod.functions[0]!, mod);
  const nodeProof = proveWasmEquivalence({
    wasmBytes: divWasm,
    exportName: "safe_div",
    candidateCode: lifted.sourceCode,
    vectorCount: 300,
  });
  assert.equal(nodeProof.equivalent, true, `Lifted divS32 failed: ${JSON.stringify(nodeProof.counterexamples)}`);

  const browserProof = proveWasmEquivalenceBrowser({
    wasmBytes: divWasm,
    exportName: "safe_div",
    candidateCode: lifted.sourceCode,
    vectorCount: 300,
  });
  assert.equal(browserProof.equivalent, true);

  // BinDiff MUST treat trap vs non-trap as divergent!
  const nonTrapWasm = assembleSingleExportWasm({
    exportName: "safe_div",
    paramTypes: ["i32", "i32"],
    resultType: "i32",
    bodyOpcodes: [
      0x20, 0x01, 0x45, // b === 0
      0x04, 0x7f, 0x41, 0x00, // if -> 0
      0x05, 0x20, 0x00, 0x20, 0x01, 0x6d, // else -> a / b
      0x0b,
    ],
  });
  const trapDiff = diffWasmBinaries(divWasm, nonTrapWasm, 200);
  assert.equal(trapDiff.functions[0]?.status, "modified_divergent");
  assert.equal(trapDiff.functions[0]?.semanticEquivalent, false);
  assert.ok(String(trapDiff.functions[0]?.firstDivergence?.expectedWasm ?? "").startsWith("TRAP"));
});

test("P0 #3 & #6: Decoder handles 0xfc multi-byte ops, sign-ext, typed select; CFG handles br_table & terminates unconditional br", () => {
  // 1. br_table + value-bearing br + ctz + i32.extend8_s
  const brTableWasm = assembleSingleExportWasm({
    exportName: "dispatch_op",
    paramTypes: ["i32", "i32"],
    resultType: "i32",
    bodyOpcodes: [
      0x02, 0x7f, // block $out (result i32)
      0x02, 0x40, // block $c1
      0x02, 0x40, // block $c0
      0x20, 0x00, // local.get 0 (selector)
      0x0e, 0x02, 0x00, 0x01, 0x01, // br_table 0 1 default=1
      0x0b, // end $c0
      0x20, 0x01, 0x68, // i32.ctz(p1)
      0x0c, 0x01, // br $out (carrying result!)
      0x0b, // end $c1
      0x20, 0x01, 0xc0, // i32.extend8_s(p1)
      0x0b, // end $out
    ],
  });

  const mod = decodeWasmModule(brTableWasm);
  const fn = mod.functions[0]!;
  assert.ok(fn.instructions.some((i) => i.mnemonic === "br_table"));
  assert.ok(fn.instructions.some((i) => i.mnemonic === "i32.ctz"));
  assert.ok(fn.instructions.some((i) => i.mnemonic === "i32.extend8_s"));

  // Lifter MUST prove 1,000/1,000 bit-exact on br_table + ctz + extend8_s!
  const lifted = liftWasmFunction(fn, mod);
  const proof = proveWasmEquivalence({
    wasmBytes: brTableWasm,
    exportName: "dispatch_op",
    candidateCode: lifted.sourceCode,
    vectorCount: 1000,
  });
  assert.equal(proof.equivalent, true, `br_table lift failed: ${JSON.stringify(proof.counterexamples)}`);

  // CFG MUST emit br_table case/default edges AND no bogus fallthrough from unconditional br!
  const cfg = buildWasmCfg(fn);
  assert.ok(cfg.edges.some((e) => e.label === "case 0"));
  assert.ok(cfg.edges.some((e) => e.label === "default"));
  const brBlock = cfg.blocks.find((b) => b.instructions.some((ins) => ins.startsWith("br 1")));
  assert.ok(brBlock !== undefined);
  assert.equal(
    cfg.edges.some((e) => e.from === brBlock!.id && e.kind === "fallthrough"),
    false,
    "Unconditional br must NOT emit a bogus fallthrough edge",
  );

  // 2. 0xfc multi-byte ops (memory.fill 0xfc 0x0b + memory.copy 0xfc 0x0a + i32.trunc_sat_f64_s 0xfc 0x02) + typed select (0x1c)
  const extWasm = assembleSingleExportWasm({
    exportName: "bulk_ops",
    paramTypes: ["i32"],
    resultType: "i32",
    memoryPages: 1,
    bodyOpcodes: [
      0x41, 0x00, 0x41, 0x2a, 0x41, 0x04, 0xfc, 0x0b, 0x00, // memory.fill(0, 0x2a, 4)
      0x41, 0x10, 0x41, 0x00, 0x41, 0x04, 0xfc, 0x0a, 0x00, 0x00, // memory.copy(16, 0, 4)
      0x41, 0x10, 0x2d, 0x00, 0x00, // i32.load8_u at 16
      0x41, 0x01, 0x20, 0x00, 0x1c, 0x01, 0x7f, // typed select (i32)
    ],
  });
  const extMod = decodeWasmModule(extWasm);
  const extIns = extMod.functions[0]!.instructions.map((i) => i.mnemonic);
  assert.ok(extIns.includes("memory.fill"));
  assert.ok(extIns.includes("memory.copy"));
  assert.ok(extIns.includes("select"));
  const extLifted = liftWasmFunction(extMod.functions[0]!, extMod);
  const extProof = proveWasmEquivalence({
    wasmBytes: extWasm,
    exportName: "bulk_ops",
    candidateCode: extLifted.sourceCode,
    vectorCount: 100,
  });
  assert.equal(extProof.equivalent, true, `bulk_ops lift failed: ${JSON.stringify(extProof.counterexamples)}`);
});

test("P0 #2 & #6: Pure-JS SHA-256 matches Node crypto, ELF64 .shstrtab resolves names, Gemini uses x-goog-api-key header", async () => {
  // 1. Pure-JS SHA-256 exact match against Node crypto
  for (const sample of [new Uint8Array(0), new TextEncoder().encode("abc"), getDemoChallenges()[6]!.wasmBytes]) {
    const expected = createHash("sha256").update(sample).digest("hex");
    assert.equal(computeSha256Hex(sample), expected);
  }

  // 2. ELF64 with 64-bit section headers + .shstrtab resolving ".text"
  const elf = new Uint8Array(512);
  const dv = new DataView(elf.buffer);
  elf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0); // ELF64 LE
  dv.setUint16(18, 0x3e, true); // x86_64
  const shoff = 128;
  dv.setUint32(40, shoff, true); // e_shoff lo
  dv.setUint32(44, 0, true); // e_shoff hi
  dv.setUint16(58, 64, true); // e_shentsize = 64
  dv.setUint16(60, 3, true); // e_shnum = 3 (null, .text, .shstrtab)
  dv.setUint16(62, 2, true); // e_shstrndx = 2

  // Put .text payload at offset 384 (size 16) and .shstrtab at offset 416 ("\0.text\0.shstrtab\0")
  const strtab = new TextEncoder().encode("\0.text\0.shstrtab\0");
  elf.set([0x90, 0x90, 0xc3, 0x90], 384);
  elf.set(strtab, 416);

  // Section 1 (.text) header at shoff + 64
  const sh1 = shoff + 64;
  dv.setUint32(sh1 + 0, 1, true); // sh_name = 1 (".text")
  dv.setUint32(sh1 + 8, 0x6, true); // SHF_ALLOC | SHF_EXECINSTR
  dv.setUint32(sh1 + 24, 384, true); // sh_offset
  dv.setUint32(sh1 + 32, 16, true); // sh_size

  // Section 2 (.shstrtab) header at shoff + 128
  const sh2 = shoff + 128;
  dv.setUint32(sh2 + 0, 7, true); // sh_name = 7 (".shstrtab")
  dv.setUint32(sh2 + 24, 416, true); // sh_offset
  dv.setUint32(sh2 + 32, strtab.length, true); // sh_size

  const elfReport = analyzeBinaryForensics(elf);
  assert.equal(elfReport.format, "ELF64");
  assert.ok(elfReport.sections.some((s) => s.name === ".text" && s.flags === "XA-"));
  assert.ok(elfReport.sections.some((s) => s.name === ".shstrtab"));

  // 3. Gemini CEGIS driver sends x-goog-api-key header, NOT ?key= query param
  let capturedUrl = "";
  let capturedHeader = "";
  const mockGemini = createServer((req, res) => {
    capturedUrl = req.url ?? "";
    capturedHeader = String(req.headers["x-goog-api-key"] ?? "");
    req.on("data", () => {});
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          candidates: [
            {
              content: {
                parts: [{ text: "function fnv1a_mix(h, b) { return Math.imul((h | 0) ^ (b & 0xff), 16777619); }" }],
              },
            },
          ],
        }),
      );
    });
  });
  await new Promise<void>((resolve) => mockGemini.listen(0, "127.0.0.1", resolve));
  const gPort = (mockGemini.address() as { port: number }).port;
  try {
    const ch = getDemoChallenges()[0]!;
    const mod = decodeWasmModule(ch.wasmBytes);
    const lifted = liftWasmFunction(mod.functions[0]!, mod);
    const driver = new LlmCegisDriver({
      provider: "gemini",
      model: "gemini-2.5-pro",
      apiKey: "secret-gemini-test-key",
      baseUrl: `http://127.0.0.1:${gPort}/v1beta`,
    });
    const out = await driver.synthesize({ lifted, iteration: 1 });
    assert.ok(out.code.includes("fnv1a_mix"));
    assert.equal(capturedHeader, "secret-gemini-test-key");
    assert.equal(capturedUrl.includes("key="), false, "API key must NOT appear in URL query string");
  } finally {
    await new Promise<void>((resolve) => mockGemini.close(() => resolve()));
  }
});

// ============================================================================
// Round 2 Security, Soundness & Performance Regression Tests (P0 #1-#4, P1 #5-#8, P2)
// ============================================================================

test("R2 P0 #1: node:vm blocks microtaskMode infinite loops and ignores globalThis.__bo_err getter attacks", () => {
  const ch = getDemoChallenges()[0]!; // fnv1a_mix(a, b)

  // 1. Mutable globalThis.__bo_err getter hang/spoof MUST NOT hang or spoof the host
  const getterHang = `
    Object.defineProperty(globalThis, "__bo_err", {
      get() { while (true) {} },
      configurable: true,
    });
    function fnv1a_mix(h, b) {
      return Math.imul((h | 0) ^ (b & 0xff), 16777619);
    }
  `;
  const getterProof = proveWasmEquivalence({
    wasmBytes: ch.wasmBytes,
    exportName: "fnv1a_mix",
    candidateCode: getterHang,
    vectorCount: 100,
  });
  assert.equal(getterProof.equivalent, true, "globalThis.__bo_err getter must be completely ignored by host IPC");

  // 2. Promise / queueMicrotask are disabled in the VM prelude (<500ms clean failure, no hang or async_hooks abort)
  const tPromise = Date.now();
  const topLevelMicrotask = `
    Promise.resolve().then(() => { while (true) {} });
    function fnv1a_mix(h, b) { return 0; }
  `;
  const topProof = proveWasmEquivalence({
    wasmBytes: ch.wasmBytes,
    exportName: "fnv1a_mix",
    candidateCode: topLevelMicrotask,
    vectorCount: 20,
  });
  assert.equal(topProof.equivalent, false);
  assert.ok(Date.now() - tPromise < 500, "Blocked Promise must fail quickly without hanging");

  const tCallPromise = Date.now();
  const callMicrotask = `
    function fnv1a_mix(h, b) {
      Promise.resolve().then(() => { while (true) {} });
      return Math.imul((h | 0) ^ (b & 0xff), 16777619);
    }
  `;
  const callProof = proveWasmEquivalence({
    wasmBytes: ch.wasmBytes,
    exportName: "fnv1a_mix",
    candidateCode: callMicrotask,
    vectorCount: 60,
  });
  assert.equal(callProof.equivalent, false);
  assert.ok(Date.now() - tCallPromise < 500, "Blocked call-time Promise must fail quickly without hanging");

  // 3. Async microtask infinite loop under microtaskMode: "afterEvaluate" MUST time out cleanly
  //    (run in isolated subprocess without NODE_TEST_CONTEXT to avoid Node v25 async_hooks conflict)
  const cleanEnv = { ...process.env };
  delete cleanEnv.NODE_TEST_CONTEXT;
  const oracleModuleUrl = new URL("../src/oracle.js", import.meta.url).href;
  const demoModuleUrl = new URL("../src/demo-binaries.js", import.meta.url).href;
  const tSub = Date.now();
  const sub = spawnSync(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `
        import { proveWasmEquivalence } from ${JSON.stringify(oracleModuleUrl)};
        import { getDemoChallenges } from ${JSON.stringify(demoModuleUrl)};
        const ch = getDemoChallenges()[0];
        const proof = proveWasmEquivalence({
          wasmBytes: ch.wasmBytes,
          exportName: "fnv1a_mix",
          candidateCode: "function fnv1a_mix(h, b) { (async () => { await 0; while (true) {} })(); return 0; }",
          vectorCount: 60,
        });
        console.log(JSON.stringify(proof));
      `,
    ],
    { encoding: "utf8", env: cleanEnv, timeout: 10000 },
  );
  const subElapsed = Date.now() - tSub;
  assert.equal(sub.status, 0, `Subprocess failed: ${sub.stderr}`);
  assert.ok(subElapsed < 3000, `Subprocess timeout test took too long: ${subElapsed}ms`);
  const asyncProof = JSON.parse(sub.stdout.trim()) as {
    equivalent: boolean;
    counterexamples: Array<{ actualCandidate: string }>;
  };
  assert.equal(asyncProof.equivalent, false);
  assert.ok(
    String(asyncProof.counterexamples[0]?.actualCandidate ?? "").toLowerCase().includes("timed out"),
    `Expected async microtask timeout, got: ${asyncProof.counterexamples[0]?.actualCandidate}`,
  );
});

test("R2 P0 #2: lifter & oracles sanitize unsafe exportName and callee identifiers", () => {
  assert.equal(isSafeJsIdent("fnv1a_mix"), true);
  assert.equal(isSafeJsIdent("eval"), false);
  assert.equal(isSafeJsIdent("constructor"), false);
  assert.equal(isSafeJsIdent("window"), false);
  assert.equal(isSafeJsIdent("globalThis"), false);
  assert.equal(isSafeJsIdent("process"), false);
  assert.equal(isSafeJsIdent("foo(){alert(1)}//"), false);
  assert.equal(sanitizeJsIdent("eval", "func_0"), "func_0");
  assert.equal(sanitizeJsIdent("a*/alert(1)/*\n", "func_3"), "func_3");

  // WASM module with malicious exportName attempting JS injection
  const evilName = "x(){globalThis.pwned=1}/*/\\n";
  const evilWasm = assembleSingleExportWasm({
    exportName: evilName,
    paramTypes: ["i32"],
    resultType: "i32",
    bodyOpcodes: [0x20, 0x00],
  });
  const mod = decodeWasmModule(evilWasm);
  const lifted = liftWasmFunction(mod.functions[0]!, mod);
  assert.equal(lifted.exportName, "func_0");
  assert.ok(lifted.sourceCode.includes("function func_0("));
  assert.equal(lifted.sourceCode.includes("function x("), false);
  assert.equal(lifted.sourceCode.includes("*/"), false, "Raw export comment must strip */");

  // Also test callee.exportName sanitization via synthetic moduleInfo
  const callerFn = {
    index: 0,
    exportName: "main",
    typeIndex: 0,
    signature: { params: ["i32"] as const as ["i32"], results: ["i32"] as const as ["i32"] },
    locals: [],
    instructions: [
      { offset: 0, opcode: 0x20, mnemonic: "local.get", immediates: [0] },
      { offset: 2, opcode: 0x10, mnemonic: "call", immediates: [1] },
      { offset: 4, opcode: 0x0b, mnemonic: "end", immediates: [] },
    ],
    rawCodeBytes: 5,
  };
  const evilCallee = {
    index: 1,
    exportName: "constructor",
    typeIndex: 0,
    signature: { params: ["i32"] as const as ["i32"], results: ["i32"] as const as ["i32"] },
    locals: [],
    instructions: [
      { offset: 0, opcode: 0x20, mnemonic: "local.get", immediates: [0] },
      { offset: 2, opcode: 0x0b, mnemonic: "end", immediates: [] },
    ],
    rawCodeBytes: 3,
  };
  const syntheticLift = liftWasmFunction(callerFn, {
    version: 1,
    types: [{ params: ["i32"], results: ["i32"] }],
    globals: [],
    dataSegments: [],
    exports: [],
    functions: [callerFn, evilCallee],
    sections: [],
    hasMemory: false,
  });
  assert.ok(syntheticLift.sourceCode.includes("func_1("));
  assert.ok(syntheticLift.sourceCode.includes("function func_1("));
  assert.equal(syntheticLift.sourceCode.includes("function constructor("), false);

  // Both Node VM oracle and Browser oracle MUST reject unsafe exportName identifiers
  const nodeRes = proveWasmEquivalence({
    wasmBytes: evilWasm,
    exportName: evilName,
    candidateCode: "function x() { return 0; }",
    vectorCount: 10,
  });
  assert.equal(nodeRes.equivalent, false);
  assert.ok(String(nodeRes.counterexamples[0]?.actualCandidate).includes("Invalid or unsafe"));

  const browserRes = proveWasmEquivalenceBrowser({
    wasmBytes: evilWasm,
    exportName: evilName,
    candidateCode: "function x() { return 0; }",
    vectorCount: 10,
  });
  assert.equal(browserRes.equivalent, false);
  assert.ok(String(browserRes.counterexamples[0]?.actualCandidate).includes("Invalid or unsafe"));
});

test("R2 P0 #3: escSvg & renderCfgDot escape quotes/backslashes/newlines; Workbench returns CSP/nosniff/DENY, 400, and 413", async () => {
  const xssName = 'fn" onload=\'alert(1)\'<script>\\test\nline';
  const cfg = {
    functionName: xssName,
    blocks: [
      {
        id: "BB0",
        label: 'entry "quoted" \'apos\'',
        kind: "entry" as const,
        startOffset: 0,
        endOffset: 1,
        instructions: ['i32.const 1 "a" \\ \nb'],
      },
    ],
    edges: [{ from: "BB0", to: "BB0", kind: "loop_back" as const, label: 'l"\\n\r' }],
    cyclomaticComplexity: 2,
    loopCount: 1,
    branchCount: 0,
    memoryOpCount: 0,
    maxNestingDepth: 1,
  };

  const svg = renderCfgSvg(cfg);
  assert.ok(svg.includes("&quot;"));
  assert.ok(svg.includes("&#39;"));
  assert.ok(svg.includes("&lt;script&gt;"));
  assert.equal(svg.includes('onload=\'alert(1)\''), false);
  assert.equal(svg.includes('<script>'), false);

  const dot = renderCfgDot(cfg);
  assert.ok(dot.includes('\\"'));
  assert.ok(dot.includes("\\\\"));
  assert.ok(dot.includes("\\n"));
  assert.ok(dot.includes("\\r"));

  // Workbench HTTP security headers + 400 invalid JSON + 413 payload too large + malicious exportName upload
  const server = createWorkbenchServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;

  try {
    const htmlRes = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.headers.get("x-content-type-options"), "nosniff");
    assert.equal(htmlRes.headers.get("x-frame-options"), "DENY");
    const csp = htmlRes.headers.get("content-security-policy") ?? "";
    assert.ok(csp.includes("script-src 'nonce-"), `Expected nonce CSP, got: ${csp}`);
    assert.ok(csp.includes("frame-ancestors 'none'"));

    const badJsonRes = await fetch(`http://127.0.0.1:${port}/api/prove`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{not-valid-json",
    });
    assert.equal(badJsonRes.status, 400);

    const tooBigRes = await fetch(`http://127.0.0.1:${port}/api/prove`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ id: "fnv1a-hash", code: "A".repeat(5_100_000) }),
    });
    assert.equal(tooBigRes.status, 413);

    // Upload WASM with unsafe exportName: must return 200 with sanitized func_0 and skip auto-exec
    const evilWasm = assembleSingleExportWasm({
      exportName: 'bad"()><script>',
      paramTypes: ["i32"],
      resultType: "i32",
      bodyOpcodes: [0x20, 0x00],
    });
    const uploadRes = await fetch(`http://127.0.0.1:${port}/api/upload`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        fileName: "evil.wasm",
        wasmBase64: Buffer.from(evilWasm).toString("base64"),
      }),
    });
    assert.equal(uploadRes.status, 200);
    const uploaded = (await uploadRes.json()) as {
      exportName: string;
      liftedProof: { equivalent: boolean; vectorsTested: number };
    };
    assert.equal(uploaded.exportName, "func_0");
    assert.equal(uploaded.liftedProof.equivalent, false);
    assert.equal(uploaded.liftedProof.vectorsTested, 0);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("R2 P0 #4: BinDiff detects patched global salt (0x5a -> 0x5b) AND patched .rodata S-box byte", () => {
  const sbox = getDemoChallenges().find((c) => c.id === "sbox-rodata")!;
  const orig = sbox.wasmBytes;

  // 1. Patch global #1 init value from 0x5a (LEB128 0xda 0x00) to 0x5b (LEB128 0xdb 0x00)
  // Note: 0x5a = 90 -> signed LEB128 has bit 6 set -> bytes [0xda, 0x00]
  const patchedGlobal = new Uint8Array(orig);
  let globalPatched = false;
  for (let i = 0; i < patchedGlobal.length - 2; i++) {
    if (patchedGlobal[i] === 0x41 && patchedGlobal[i + 1] === 0xda && patchedGlobal[i + 2] === 0x00) {
      patchedGlobal[i + 1] = 0xdb;
      globalPatched = true;
      break;
    }
  }
  assert.equal(globalPatched, true, "Failed to locate global salt 0x5a in sbox-rodata binary");
  const modGlobal = decodeWasmModule(patchedGlobal);
  assert.equal(modGlobal.globals[1]?.initValue, 0x5b);

  const globalDiff = diffWasmBinaries(orig, patchedGlobal, 300);
  assert.equal(globalDiff.functions[0]?.status, "modified_divergent");
  assert.equal(globalDiff.functions[0]?.semanticEquivalent, false);
  assert.ok(globalDiff.functions[0]?.firstDivergence !== undefined);

  // 2. Patch a single byte inside the 16-byte .rodata S-box data segment
  const patchedRodata = new Uint8Array(orig);
  const seg = decodeWasmModule(orig).dataSegments[0]!;
  const firstSboxByte = seg.bytes[0]!;
  let rodataPatched = false;
  for (let i = patchedRodata.length - seg.bytes.length; i >= 0; i--) {
    let match = true;
    for (let j = 0; j < seg.bytes.length; j++) {
      if (patchedRodata[i + j] !== seg.bytes[j]) {
        match = false;
        break;
      }
    }
    if (match) {
      patchedRodata[i] = firstSboxByte ^ 0x01;
      rodataPatched = true;
      break;
    }
  }
  assert.equal(rodataPatched, true, "Failed to locate S-box .rodata bytes in binary");

  const rodataDiff = diffWasmBinaries(orig, patchedRodata, 300);
  assert.equal(rodataDiff.functions[0]?.status, "modified_divergent");
  assert.equal(rodataDiff.functions[0]?.semanticEquivalent, false);
  assert.ok(rodataDiff.functions[0]?.firstDivergence !== undefined);
});

test("R2 P1 #5: WASM decoder rejects OOM locals count, bad const expr, bad data flags, and invalid negative blocktype", () => {
  const lebSection = (id: number, body: number[]) => [id, body.length, ...body];

  // 1. locals count = 0xffffffff (5-byte u32 LEB128: 0xff 0xff 0xff 0xff 0x0f)
  const oomWasm = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...lebSection(1, [0x01, 0x60, 0x00, 0x00]),
    ...lebSection(3, [0x01, 0x00]),
    ...lebSection(10, [0x01, 0x08, 0x01, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x7f, 0x0b]),
  ]);
  assert.throws(() => decodeWasmModule(oomWasm), /locals exceed safety cap/);

  // 2. Unknown opcode (0x6a i32.add) inside global const expression
  const badConstWasm = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...lebSection(6, [0x01, 0x7f, 0x00, 0x6a, 0x0b]),
  ]);
  assert.throws(() => decodeWasmModule(badConstWasm), /Unsupported opcode.*constant expression/);

  // 3. Invalid Section 11 data segment flags = 3
  const badFlagsWasm = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...lebSection(11, [0x01, 0x03, 0x00]),
  ]);
  assert.throws(() => decodeWasmModule(badFlagsWasm), /Invalid WASM data segment flags: 3/);

  // 4. Invalid negative s33 blocktype (-10 -> 0x76)
  const badBlkTypeWasm = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...lebSection(1, [0x01, 0x60, 0x00, 0x00]),
    ...lebSection(3, [0x01, 0x00]),
    ...lebSection(10, [0x01, 0x05, 0x00, 0x02, 0x76, 0x0b, 0x0b]),
  ]);
  assert.throws(() => decodeWasmModule(badBlkTypeWasm), /Invalid WASM negative blocktype/);
});

test("R2 P1 #6: generateTypedVectors includes critical extreme pairs for 2+-param functions & catches INT32_MIN/-1 trap", () => {
  const hasPair = (vecs: Array<Array<number | bigint>>, a: number | bigint, b: number | bigint) =>
    vecs.some((v) => Object.is(v[0], a) && Object.is(v[1], b));

  const i32_2 = generateTypedVectors(["i32", "i32"], 200);
  assert.ok(hasPair(i32_2, -0x80000000, -1));
  assert.ok(hasPair(i32_2, -0x80000000, 0));
  assert.ok(hasPair(i32_2, 0x7fffffff, -1));

  const i64_2 = generateTypedVectors(["i64", "i64"], 200);
  assert.ok(hasPair(i64_2, -0x8000000000000000n, -1n));
  assert.ok(hasPair(i64_2, 0x001fffffffffffffn, 0x0020000000000001n));

  const f64_2 = generateTypedVectors(["f64", "f64"], 200);
  assert.ok(hasPair(f64_2, NaN, NaN));
  assert.ok(hasPair(f64_2, Infinity, -Infinity));
  assert.ok(hasPair(f64_2, 0, -0));

  const i32_3 = generateTypedVectors(["i32", "i32", "i32"], 200);
  assert.ok(hasPair(i32_3, -0x80000000, -1));
  assert.ok(hasPair(i32_3, 0x7fffffff, -1));

  // Oracle catches JS candidate that checks b === 0 but forgets INT32_MIN / -1 overflow trap!
  const divWasm = assembleSingleExportWasm({
    exportName: "div_s",
    paramTypes: ["i32", "i32"],
    resultType: "i32",
    bodyOpcodes: [0x20, 0x00, 0x20, 0x01, 0x6d],
  });
  const missingOverflowTrap = `function div_s(a, b) { a |= 0; b |= 0; if (b === 0) throw new RangeError("div0"); return Math.trunc(a / b) | 0; }`;
  const proof = proveWasmEquivalence({
    wasmBytes: divWasm,
    exportName: "div_s",
    candidateCode: missingOverflowTrap,
    vectorCount: 150,
  });
  assert.equal(proof.equivalent, false, "Must catch missing INT32_MIN / -1 overflow trap");
});

test("R2 P1 #7: lifter soundness (transitive usesMemory, trapping drop, call before global.set, OOB memory.fill/copy, trunc_f64_s, -0)", () => {
  const lebSection = (id: number, body: number[]) => [id, body.length, ...body];
  const strBytes = (s: string) => {
    const b = [...new TextEncoder().encode(s)];
    return [b.length, ...b];
  };

  // 1. Transitive usesMemory: main (func 0) -> helperA (func 1) -> helperB (func 2, reads mem[p0 & 255])
  const transWasm = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...lebSection(1, [0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f]), // (i32)->i32
    ...lebSection(3, [0x03, 0x00, 0x00, 0x00]),
    ...lebSection(5, [0x01, 0x00, 0x01]), // 1 memory page
    ...lebSection(7, [
      0x02,
      ...strBytes("main"), 0x00, 0x00,
      ...strBytes("memory"), 0x02, 0x00,
    ]),
    ...lebSection(10, [
      0x03,
      // func 0: call func 1
      0x06, 0x00, 0x20, 0x00, 0x10, 0x01, 0x0b,
      // func 1: call func 2
      0x06, 0x00, 0x20, 0x00, 0x10, 0x02, 0x0b,
      // func 2: load8_u(p0 & 255)
      0x0b, 0x00, 0x20, 0x00, 0x41, 0xff, 0x01, 0x71, 0x2d, 0x00, 0x00, 0x0b,
    ]),
  ]);
  const transMod = decodeWasmModule(transWasm);
  const transLift = liftWasmFunction(transMod.functions[0]!, transMod);
  assert.equal(transLift.usesMemory, true);
  assert.ok(transLift.sourceCode.includes("function main(p0, mem)"));
  const transProof = proveWasmEquivalence({
    wasmBytes: transWasm,
    exportName: "main",
    candidateCode: transLift.sourceCode,
    vectorCount: 200,
  });
  assert.equal(transProof.equivalent, true, `Transitive usesMemory failed: ${JSON.stringify(transProof.counterexamples)}`);

  // 2. drop of trapping i32.div_s MUST still trap when b === 0
  const dropTrapWasm = assembleSingleExportWasm({
    exportName: "drop_div",
    paramTypes: ["i32", "i32"],
    resultType: "i32",
    bodyOpcodes: [0x20, 0x00, 0x20, 0x01, 0x6d, 0x1a, 0x41, 0x07], // drop(a/b); return 7
  });
  const dropMod = decodeWasmModule(dropTrapWasm);
  const dropLift = liftWasmFunction(dropMod.functions[0]!, dropMod);
  assert.ok(dropLift.sourceCode.includes("divS32("));
  const dropProof = proveWasmEquivalence({
    wasmBytes: dropTrapWasm,
    exportName: "drop_div",
    candidateCode: dropLift.sourceCode,
    vectorCount: 200,
  });
  assert.equal(dropProof.equivalent, true, `drop_div failed: ${JSON.stringify(dropProof.counterexamples)}`);

  // 3. Queued value-returning call MUST be materialized before global.set!
  // main(x): push call read_g(), set g = 99, add old_g + 1 -> must return 10 + 1 = 11, NOT 99 + 1 = 100!
  const callGlobalWasm = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...lebSection(1, [
      0x02,
      0x60, 0x01, 0x7f, 0x01, 0x7f, // type 0: (i32)->i32
      0x60, 0x00, 0x01, 0x7f,       // type 1: ()->i32
    ]),
    ...lebSection(3, [0x02, 0x00, 0x01]),
    ...lebSection(6, [0x01, 0x7f, 0x01, 0x41, 0x0a, 0x0b]), // mutable i32 global = 10
    ...lebSection(7, [0x01, ...strBytes("main"), 0x00, 0x00]),
    ...lebSection(10, [
      0x02,
      // func 0: call 1; i32.const 99; global.set 0; local.get 0; i32.add
      0x0c, 0x00, 0x10, 0x01, 0x41, 0xe3, 0x00, 0x24, 0x00, 0x20, 0x00, 0x6a, 0x0b,
      // func 1: global.get 0
      0x04, 0x00, 0x23, 0x00, 0x0b,
    ]),
  ]);
  const cgMod = decodeWasmModule(callGlobalWasm);
  const cgLift = liftWasmFunction(cgMod.functions[0]!, cgMod);
  assert.ok(cgLift.sourceCode.includes("const __s"), `Expected call temp materialization:\n${cgLift.sourceCode}`);
  const cgProof = proveWasmEquivalence({
    wasmBytes: callGlobalWasm,
    exportName: "main",
    candidateCode: cgLift.sourceCode,
    vectorCount: 100,
  });
  assert.equal(cgProof.equivalent, true, `call before global.set failed: ${JSON.stringify(cgProof.counterexamples)}`);

  // 4. memory.fill traps on out-of-bounds instead of clamping (verified against full 65,536B WASM page)
  const oobFillWasm = assembleSingleExportWasm({
    exportName: "oob_fill",
    paramTypes: ["i32", "i32"],
    resultType: "i32",
    memoryPages: 1,
    bodyOpcodes: [0x20, 0x00, 0x41, 0x55, 0x20, 0x01, 0xfc, 0x0b, 0x00, 0x41, 0x01],
  });
  const oobMod = decodeWasmModule(oobFillWasm);
  const oobLift = liftWasmFunction(oobMod.functions[0]!, oobMod);
  assert.ok(oobLift.sourceCode.includes("memory access out of bounds"));
  const oobBuf = new ArrayBuffer(oobFillWasm.byteLength);
  new Uint8Array(oobBuf).set(oobFillWasm);
  const oobInst = new WebAssembly.Instance(new WebAssembly.Module(oobBuf));
  const oobWasmFn = oobInst.exports.oob_fill as (d: number, n: number) => number;
  const oobWasmMem = new Uint8Array((oobInst.exports.memory as WebAssembly.Memory).buffer);
  const oobJsFn = new Function(`${oobLift.sourceCode}\nreturn oob_fill;`)() as (
    d: number,
    n: number,
    mem: Uint8Array,
  ) => number;
  const oobCases: Array<[number, number, boolean]> = [
    [0, 4097, false],
    [0, 65536, false],
    [1, 65536, true],
    [65535, 2, true],
    [-1, 1, true],
    [0, -1, true],
    [65536, 0, false],
    [65537, 0, true],
  ];
  for (const [d, n, shouldTrap] of oobCases) {
    oobWasmMem.fill(0);
    const candMem = new Uint8Array(65536);
    let wTrap = false;
    let jTrap = false;
    try {
      oobWasmFn(d, n);
    } catch {
      wTrap = true;
    }
    try {
      oobJsFn(d, n, candMem);
    } catch {
      jTrap = true;
    }
    assert.equal(wTrap, shouldTrap, `WASM trap mismatch for (${d}, ${n})`);
    assert.equal(jTrap, shouldTrap, `Lifted JS trap mismatch for (${d}, ${n})`);
    if (!shouldTrap) {
      assert.deepEqual(candMem, oobWasmMem, `Memory mismatch for (${d}, ${n})`);
    }
  }

  // 5. i32.trunc_f64_s traps on NaN / +-Infinity / out-of-range
  const truncWasm = assembleSingleExportWasm({
    exportName: "trunc_d",
    paramTypes: ["f64"],
    resultType: "i32",
    bodyOpcodes: [0x20, 0x00, 0xaa],
  });
  const truncMod = decodeWasmModule(truncWasm);
  const truncLift = liftWasmFunction(truncMod.functions[0]!, truncMod);
  assert.ok(truncLift.sourceCode.includes("truncF64S("));
  const truncProof = proveWasmEquivalence({
    wasmBytes: truncWasm,
    exportName: "trunc_d",
    candidateCode: truncLift.sourceCode,
    vectorCount: 200,
  });
  assert.equal(truncProof.equivalent, true, `trunc_d failed: ${JSON.stringify(truncProof.counterexamples)}`);

  // 6. f64.const -0 preserves negative zero sign
  const negZeroWasm = assembleSingleExportWasm({
    exportName: "neg_zero",
    paramTypes: [],
    resultType: "f64",
    bodyOpcodes: [0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80],
  });
  const nzMod = decodeWasmModule(negZeroWasm);
  const nzLift = liftWasmFunction(nzMod.functions[0]!, nzMod);
  assert.ok(nzLift.sourceCode.includes("-0"), `Expected -0 literal in:\n${nzLift.sourceCode}`);
  const nzProof = proveWasmEquivalence({
    wasmBytes: negZeroWasm,
    exportName: "neg_zero",
    candidateCode: nzLift.sourceCode,
    vectorCount: 5,
  });
  assert.equal(nzProof.equivalent, true);
});

test("R2 P2: MCP rejects directory path and oracles do NOT treat ReferenceError as a WASM trap", async () => {
  // 1. MCP rejects directory path (st.isFile())
  const tmp = mkdtempSync(join(tmpdir(), "binoracle-dir-"));
  try {
    const resp = (await handleBinoracleMcp({
      jsonrpc: "2.0",
      id: 99,
      method: "tools/call",
      params: { name: "inspect_binary", arguments: { filePath: tmp } },
    })) as { result: { isError?: boolean; content: Array<{ text: string }> } };
    assert.equal(resp.result.isError, true);
    assert.ok(resp.result.content[0]?.text.includes("not a regular file"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  // 2. ReferenceError typo in candidate JS must NOT match a genuine WASM trap
  const divWasm = assembleSingleExportWasm({
    exportName: "safe_div",
    paramTypes: ["i32", "i32"],
    resultType: "i32",
    bodyOpcodes: [0x20, 0x00, 0x20, 0x01, 0x6d],
  });
  const typoJs = `function safe_div(a, b) { return undeclaredVar + a + b; }`;
  const bProof = proveWasmEquivalenceBrowser({
    wasmBytes: divWasm,
    exportName: "safe_div",
    candidateCode: typoJs,
    vectorCount: 50,
  });
  assert.equal(bProof.equivalent, false);
  assert.ok(
    bProof.counterexamples.some((c) => String(c.actualCandidate).includes("ReferenceError")),
    `Expected ReferenceError mismatch, got: ${JSON.stringify(bProof.counterexamples)}`,
  );

  const nProof = proveWasmEquivalence({
    wasmBytes: divWasm,
    exportName: "safe_div",
    candidateCode: typoJs,
    vectorCount: 50,
  });
  assert.equal(nProof.equivalent, false);
  assert.ok(
    nProof.counterexamples.some((c) => String(c.actualCandidate).includes("ReferenceError")),
    `Expected Node VM ReferenceError mismatch, got: ${JSON.stringify(nProof.counterexamples)}`,
  );
});
