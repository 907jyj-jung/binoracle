# binoracle

[![CI](https://github.com/907jyj-jung/binoracle/actions/workflows/ci.yml/badge.svg)](https://github.com/907jyj-jung/binoracle/actions/workflows/ci.yml) [![Live Browser Workbench](https://img.shields.io/badge/Live%20WASM%20Workbench-907jyj--jung.github.io%2Fbinoracle-0ea5e9?style=flat-square)](https://907jyj-jung.github.io/binoracle/) [![Release](https://img.shields.io/badge/release-v0.3.0-22c55e?style=flat-square)](https://github.com/907jyj-jung/binoracle/releases/tag/v0.3.0) [![Zero Deps](https://img.shields.io/badge/dependencies-0-22c55e?style=flat-square)](package.json) [![Node](https://img.shields.io/badge/node-%3E%3D20-339933?style=flat-square)](package.json) [![License: MIT](https://img.shields.io/badge/license-MIT-52525b?style=flat-square)](LICENSE)

**binoracle** is a zero-dependency **binary reverse engineering engine** and **CEGIS (Counterexample-Guided Inductive Synthesis) differential equivalence verification engine**.

Traditional decompilers emit unreadable pseudo-code; naive AI decompilers hallucinate subtle integer-overflow, 64-bit `BigInt`, signed-vs-unsigned, linear-memory, stack-aliasing, trap, or control-flow bugs. `binoracle` parses raw WebAssembly binaries from scratch (**~150+ decoded opcodes / ~85+ symbolically lifted opcodes** across `i32`, `i64`, `f32`/`f64`, Linear Memory, globals, `.rodata` data segments, `0xfc` prefix ops, and `br_table`), extracts Basic-Block **Control-Flow Graphs (CFG)**, performs **BinDiff-style structural + semantic binary diffing**, inspects PE/ELF/Mach-O Shannon entropy, and **executes the original opaque `.wasm` binary natively in V8 against every decompiled candidate across 1,000+ adversarial fuzz vectors with trap-equivalence checking and QuickCheck-style counterexample shrinking** — feeding exact shrunken counterexamples back into **Grok, Claude, GPT, or Gemini** until bit-exact differential equivalence converges.

👉 **[Launch the Live Client-Side Browser WASM Workbench → https://907jyj-jung.github.io/binoracle/](https://907jyj-jung.github.io/binoracle/)** *(100% client-side native browser `WebAssembly.Instance`, drag-and-drop any `.wasm`, live SVG CFG, symbolic lifter & 1,000-vector differential oracle — zero install, zero upload)*

📚 **Engineering Docs:** [Architecture](ARCHITECTURE.md) · [Threat Model & Verification Guarantees](THREAT_MODEL.md) · [Changelog](CHANGELOG.md) · [Security Policy](SECURITY.md)

> **Honest Verification Scope:** `binoracle` performs **bounded Differential Equivalence Verification** (1,000+ adversarial corner cases + fuzz vectors + trap & linear-memory checks), **not** an unbounded SMT/SAT formal proof over all `2^64` inputs. Every counterexample is a 100% sound concrete witness of non-equivalence; see [`THREAT_MODEL.md`](THREAT_MODEL.md) for the exact trade-off vs. SMT solvers and OS-sandboxing guidance for untrusted inputs.

![BinOracle Reverse Engineering Workbench](docs/workbench-preview.png)

---

## Offline Simulated CEGIS Demo Output (`node dist/cli.js demo`)

> **Note:** `binoracle demo` runs **zero-API-key offline simulated CEGIS replays** (pre-authored naive buggy → repaired candidates evaluated live against real compiled `.wasm` binaries in V8) to demonstrate the differential oracle, linear-memory diff, and counterexample shrinker without requiring API keys. For **live LLM-driven synthesis**, run `binoracle cegis ./target.wasm --fn <export> --provider grok`.

```text
[fnv1a_mix] FNV-1a 32-bit Hash Round (57B · CFG 1 BBs, CC=1)
  Symbolic Lift : VERIFIED 1000/1000 bit-exact (144ms)
  CEGIS Iter #1 : FAILED 527/1000 — (1095241455, 0) [shrunk from (1359758873, -533834434)] WASM=-1284537795 != JS=-1284537796
  CEGIS Iter #2 : REPAIRED & VERIFIED BIT-EXACT (1000/1000 vectors)

[arx_cipher_round] ARX Symmetric Cipher Round (63B · CFG 1 BBs, CC=1)
  Symbolic Lift : VERIFIED 1000/1000 bit-exact
  CEGIS Iter #1 : FAILED 516/1000 — (0, -2) WASM=-135 != JS=-7
  CEGIS Iter #2 : REPAIRED & VERIFIED BIT-EXACT (1000/1000 vectors)

[gcd_iter] Iterative Unsigned Euclidean GCD (73B · CFG 5 BBs, CC=3)
  Symbolic Lift : VERIFIED 1000/1000 bit-exact
  CEGIS Iter #1 : FAILED 418/1000 — (1, -1) WASM=1 != JS=-1
  CEGIS Iter #2 : REPAIRED & VERIFIED BIT-EXACT (1000/1000 vectors)

[fee_clamp_bps] Branching Financial Fee Calculator (84B · CFG 7 BBs, CC=3)
  Symbolic Lift : VERIFIED 1000/1000 bit-exact
  CEGIS Iter #1 : FAILED 638/1000 — (1, -1) WASM=0 != JS=-1
  CEGIS Iter #2 : REPAIRED & VERIFIED BIT-EXACT (1000/1000 vectors)

[splitmix64_next] SplitMix64 64-bit PRNG Finalizer (91B · i64 BigInt · CFG 1 BBs, CC=1)
  Symbolic Lift : VERIFIED 1000/1000 bit-exact
  CEGIS Iter #1 : FAILED 255/1000 — (0n) WASM=8027708235496024902n != JS=9978374434931198n
  CEGIS Iter #2 : REPAIRED & VERIFIED BIT-EXACT (1000/1000 vectors)

[xor_stream_crypt] Linear-Memory XOR Stream Cipher (149B · CFG 5 BBs, CC=3)
  Symbolic Lift : VERIFIED 1000/1000 bit-exact + linear memory bytes verified
  CEGIS Iter #1 : FAILED 60/1000 — (0, -1, 0) [mem@0x1] WASM=8609 != JS=6678
  CEGIS Iter #2 : REPAIRED & VERIFIED BIT-EXACT (1000/1000 vectors)
```

---

## Comparison vs. Traditional & Naive AI Decompilers

| Capability | Static Decompilers (Ghidra/wasm2c) | Naive LLM Decompilation | **`binoracle` v0.3** |
| :--- | :---: | :---: | :---: |
| Readable semantic code & algorithm naming | Low (raw locals/gotos) | High | **High (CEGIS-guided Grok/Claude/GPT/Gemini)** |
| **Differential equivalence verification** | None | None (hallucinates bugs!) | **1,000-vector V8 Oracle (`i32`/`i64`/`f64`/Memory/Traps)** |
| **QuickCheck-style Counterexample Shrinking** | None | None | **Unit probes + binary-search delta-minimizer** |
| **Basic-Block CFG + BinDiff Semantic Diff** | Heavy native install | None | **Built-in SVG/Mermaid/DOT CFG + V8 semantic binary diff** |
| **PE / ELF / Mach-O / WASM Shannon entropy forensics** | Separate tools | None | **Built-in (flags packed sections >= 7.0 bits/byte)** |
| **Zero runtime deps + Live Browser Workbench + MCP** | Heavy native install | SaaS | **Pure TypeScript (`"dependencies": {}`) + Browser UI + 5 MCP tools** |

---

## Quick Start

```bash
git clone https://github.com/907jyj-jung/binoracle.git
cd binoracle
npm ci
npm run build

# 1. Run offline simulated CEGIS demo across compiled WASM challenges (zero API key)
node dist/cli.js demo

# 2. Launch Local Reverse Engineering Workbench (http://127.0.0.1:4848, CSRF Origin-locked)
node dist/cli.js ui

# 3. Extract Basic-Block Control-Flow Graph (json / mermaid / dot / svg)
node dist/cli.js cfg ./target.wasm --format mermaid

# 4. Structural opcode + V8 semantic differential diff between two .wasm binaries
node dist/cli.js diff ./v1.wasm ./v2.wasm

# 5. Inspect any PE (.exe/.dll), ELF, Mach-O, or WASM binary for section entropy & strings
node dist/cli.js inspect ./target.wasm

# 6. Run LIVE LLM-driven CEGIS semantic decompilation with xAI Grok 4.7 (or Claude / GPT / Gemini)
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
  wasm-decoder.ts    From-scratch LEB128 + multi-section WASM decoder (globals, .rodata, 0xfc, br_table, ~150+ opcodes)
  wasm-lifter.ts     Symbolic stack-to-JS lifter (~85+ opcodes) + temp-materialization aliasing rules + fingerprinter
  cfg.ts             Basic-Block Control-Flow Graph builder, McCabe cyclomatic complexity, SVG/Mermaid/DOT renderers
  oracle.ts          1,000-vector V8 WebAssembly.Instance vs hardened node:vm Oracle + trap/memory diff + Shrinker
  binary-diff.ts     BinDiff-style opcode bigram similarity + V8 semantic differential binary differ
  cegis.ts           Counterexample-Guided Inductive Synthesis loop for Grok, Claude, GPT & Gemini
  demo-binaries.ts   From-scratch WASM binary assembler + compiled reverse-engineering challenges
  workbench-ui.ts    Local loopback Workbench UI (127.0.0.1 + CSRF Origin lock + drag-drop .wasm upload)
  mcp-server.ts      Native stdio MCP server (5 tools: inspect_binary, disassemble_and_lift_wasm, prove_equivalence, build_wasm_cfg, diff_wasm_binaries)
docs/                Live client-side Browser WASM Workbench (GitHub Pages)
```

For deep dives into aliasing-safe temp materialization, oracle hardening, and differential vs. SMT guarantees, read [`ARCHITECTURE.md`](ARCHITECTURE.md), [`THREAT_MODEL.md`](THREAT_MODEL.md), and [`CHANGELOG.md`](CHANGELOG.md).

---

## FAQ & When to Use

- **When should I use `binoracle`?**  
  Use `binoracle` whenever you need to reverse-engineer opaque WebAssembly modules (`i32`, `i64`, `f32`/`f64`, linear memory, globals, `.rodata`), generate Control-Flow Graphs, semantically diff two compiled `.wasm` versions, triage packed PE/ELF binaries by Shannon entropy, or verify that an AI-refactored/decompiled function matches the original binary bit-for-bit across adversarial fuzz vectors.
- **Why do naive LLM decompilers fail on WebAssembly?**  
  JavaScript numbers are IEEE-754 float64, whereas WebAssembly uses strict 32-bit/64-bit two's-complement wraparound (`Math.imul`, `| 0`, `>>> 0`, `BigInt.asIntN(64, ...)`, `BigInt.asUintN(64, ...)`), explicit linear memory mutation, stack-to-local aliasing order, and deterministic traps. Naive LLM decompilations routinely pass toy inputs while silently corrupting real hashes, ciphers, and memory buffers. `binoracle` catches, shrinks, and feeds these concrete counterexamples back into the synthesizer in milliseconds.

## License

MIT
