# binoracle

[![Release](https://img.shields.io/badge/release-v0.2.0-0ea5e9?style=flat-square)](https://github.com/907jyj-jung/binoracle/releases/tag/v0.2.0) [![Live Docs](https://img.shields.io/badge/docs-GitHub%20Pages-10b981?style=flat-square)](https://907jyj-jung.github.io/binoracle/) [![Zero Deps](https://img.shields.io/badge/dependencies-0-22c55e?style=flat-square)](package.json) [![Node](https://img.shields.io/badge/node-%3E%3D20-339933?style=flat-square)](package.json) [![License: MIT](https://img.shields.io/badge/license-MIT-52525b?style=flat-square)](LICENSE)

**binoracle** is a zero-dependency **binary reverse engineering engine** and **CEGIS (Counterexample-Guided Inductive Synthesis) differential equivalence prover**.

Traditional decompilers emit unreadable pseudo-code; naive AI decompilers hallucinate subtle integer-overflow, 64-bit `BigInt`, signed-vs-unsigned, linear-memory, or control-flow bugs. `binoracle` parses raw WebAssembly 1.0 binaries from scratch (**120+ opcodes** across `i32`, `i64`, `f32`/`f64`, and Linear Memory), extracts Basic-Block **Control-Flow Graphs (CFG)**, performs **BinDiff-style structural + semantic binary diffing**, inspects PE/ELF Shannon entropy, and **executes the original opaque `.wasm` binary natively in V8 against every decompiled candidate across 1,000+ adversarial fuzz vectors with QuickCheck-style counterexample shrinking** — feeding exact shrunken counterexamples back into **Grok, Claude, GPT, or Gemini** until **100% bit-exact equivalence** is proven.

![BinOracle v0.2 Reverse Engineering Workbench](docs/workbench-preview.png)

---

## Verified CEGIS Demo Output (`node dist/cli.js demo`)

```text
[fnv1a_mix] FNV-1a 32-bit Hash Round (57B · CFG 1 BBs, CC=1)
  Symbolic Lift : PROVEN 1000/1000 bit-exact (144ms)
  CEGIS Iter #1 : FAILED 527/1000 — (1095241455, 0) [shrunk from (1359758873, -533834434)] WASM=-1284537795 != JS=-1284537796
  CEGIS Iter #2 : REPAIRED & PROVEN BIT-EXACT (1000/1000 vectors)

[arx_cipher_round] ARX Symmetric Cipher Round (63B · CFG 1 BBs, CC=1)
  Symbolic Lift : PROVEN 1000/1000 bit-exact
  CEGIS Iter #1 : FAILED 516/1000 — (0, -2) WASM=-135 != JS=-7
  CEGIS Iter #2 : REPAIRED & PROVEN BIT-EXACT (1000/1000 vectors)

[gcd_iter] Iterative Unsigned Euclidean GCD (73B · CFG 5 BBs, CC=3)
  Symbolic Lift : PROVEN 1000/1000 bit-exact
  CEGIS Iter #1 : FAILED 418/1000 — (1, -1) WASM=1 != JS=-1
  CEGIS Iter #2 : REPAIRED & PROVEN BIT-EXACT (1000/1000 vectors)

[fee_clamp_bps] Branching Financial Fee Calculator (84B · CFG 7 BBs, CC=3)
  Symbolic Lift : PROVEN 1000/1000 bit-exact
  CEGIS Iter #1 : FAILED 638/1000 — (1, -1) WASM=0 != JS=-1
  CEGIS Iter #2 : REPAIRED & PROVEN BIT-EXACT (1000/1000 vectors)

[splitmix64_next] SplitMix64 64-bit PRNG Finalizer (91B · i64 BigInt · CFG 1 BBs, CC=1)
  Symbolic Lift : PROVEN 1000/1000 bit-exact
  CEGIS Iter #1 : FAILED 255/1000 — (0n) WASM=8027708235496024902n != JS=9978374434931198n
  CEGIS Iter #2 : REPAIRED & PROVEN BIT-EXACT (1000/1000 vectors)

[xor_stream_crypt] Linear-Memory XOR Stream Cipher (149B · CFG 5 BBs, CC=3)
  Symbolic Lift : PROVEN 1000/1000 bit-exact + linear memory bytes verified
  CEGIS Iter #1 : FAILED 60/1000 — (0, -1, 0) [mem@0x1] WASM=8609 != JS=6678
  CEGIS Iter #2 : REPAIRED & PROVEN BIT-EXACT (1000/1000 vectors)
```

---

## Comparison vs. Traditional & Naive AI Decompilers

| Capability | Static Decompilers (Ghidra/wasm2c) | Naive LLM Decompilation | **`binoracle` v0.2** |
| :--- | :---: | :---: | :---: |
| Readable semantic code & algorithm naming | Low (raw locals/gotos) | High | **High (CEGIS-guided Grok/Claude/GPT/Gemini)** |
| **Bit-exact equivalence verification** | None | None (hallucinates bugs!) | **1,000-vector native V8 Oracle (`i32`/`i64`/`f64`/Memory)** |
| **QuickCheck-style Counterexample Shrinking** | None | None | **Binary-search delta-minimizer toward minimal failing input** |
| **Basic-Block CFG + BinDiff Semantic Diff** | Heavy native install | None | **Built-in SVG/Mermaid/DOT CFG + V8 semantic binary diff** |
| **PE / ELF / WASM Shannon entropy forensics** | Separate tools | None | **Built-in (flags packed sections > 7.0 bits/byte)** |
| **Zero runtime dependencies + Workbench + MCP** | Heavy native install | SaaS | **Pure TypeScript (`"dependencies": {}`) + Drag-Drop UI + 5 MCP tools** |

---

## Quick Start (6 Real Compiled `.wasm` Challenges — Zero API Key)

```bash
git clone https://github.com/907jyj-jung/binoracle.git
cd binoracle
npm ci
npm run build

# 1. Run 6 opaque compiled WASM challenges (FNV-1a, ARX, GCD, Fee Clamp, 64-bit SplitMix64, Linear-Memory XOR)
node dist/cli.js demo

# 2. Launch Interactive Reverse Engineering Workbench (+ drag-and-drop any .wasm binary, http://127.0.0.1:4848)
node dist/cli.js ui

# 3. Extract Basic-Block Control-Flow Graph (json / mermaid / dot / svg)
node dist/cli.js cfg ./target.wasm --format mermaid

# 4. Structural opcode + V8 semantic differential diff between two .wasm binaries
node dist/cli.js diff ./v1.wasm ./v2.wasm

# 5. Inspect any PE (.exe/.dll), ELF, Mach-O, or WASM binary for section entropy & strings
node dist/cli.js inspect ./target.wasm

# 6. Run live CEGIS semantic decompilation with xAI Grok 4.7 (or Claude / GPT / Gemini)
XAI_API_KEY=xai-... node dist/cli.js cegis ./target.wasm --fn splitmix64_next --provider grok

# 7. Register as a 5-tool MCP server for grok-build, Claude Code, Codex, or Gemini CLI
grok mcp add binoracle -- node /path/to/binoracle/dist/cli.js mcp
```

---

## Architecture

![binoracle CEGIS Architecture](docs/architecture.svg)

```text
src/
  forensics.ts       PE32/PE32+, ELF32/ELF64, Mach-O, WASM parser + Shannon entropy + hex/strings
  wasm-decoder.ts    From-scratch LEB128 + WebAssembly 1.0 section parser & 120+ opcode disassembler (i32/i64/f32/f64/Mem)
  wasm-lifter.ts     Multi-type symbolic stack-machine-to-JS lifter + crypto/hash/stream algorithmic fingerprinter
  cfg.ts             Basic-Block Control-Flow Graph builder, McCabe cyclomatic complexity, SVG/Mermaid/DOT renderers
  oracle.ts          1,000-vector V8 WebAssembly.Instance vs isolated node:vm Oracle + Linear Memory diff + Counterexample Shrinker
  binary-diff.ts     BinDiff-style opcode bigram similarity + V8 semantic differential binary equivalence prover
  cegis.ts           Counterexample-Guided Inductive Synthesis loop for Grok, Claude, GPT & Gemini
  demo-binaries.ts   From-scratch WASM 1.0 binary assembler (i32/i64/memory) + 6 real compiled reverse-engineering traps
  workbench-ui.ts    Dark-mode interactive Workbench UI (drag-drop .wasm upload, live SVG CFG, Oracle, CEGIS trace)
  mcp-server.ts      Native stdio MCP server (5 tools: inspect_binary, disassemble_and_lift_wasm, prove_equivalence, build_wasm_cfg, diff_wasm_binaries)
```

---

## FAQ & When to Use

- **When should I use `binoracle`?**  
  Use `binoracle` whenever you need to reverse-engineer opaque WebAssembly modules (`i32`, `i64`, `f32`/`f64`, or linear memory), generate Control-Flow Graphs, semantically diff two compiled `.wasm` versions, triage packed PE/ELF binaries by Shannon entropy, or guarantee that an AI-refactored/decompiled function matches the original binary bit-for-bit.
- **Why do naive LLM decompilers fail on WebAssembly?**  
  JavaScript numbers are IEEE-754 float64, whereas WebAssembly uses strict 32-bit/64-bit two's-complement wraparound (`Math.imul`, `| 0`, `>>> 0`, `BigInt.asIntN(64, ...)`, `BigInt.asUintN(64, ...)`) and explicit linear memory mutation. Naive LLM decompilations routinely pass toy inputs while silently corrupting real hashes, ciphers, and memory buffers. `binoracle` catches, shrinks, and repairs these counterexamples in milliseconds.

## License

MIT
