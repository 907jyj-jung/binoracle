# binoracle

[![Release](https://img.shields.io/badge/release-v0.1.0-0ea5e9?style=flat-square)](https://github.com/907jyj-jung/binoracle/releases/tag/v0.1.0) [![Live Docs](https://img.shields.io/badge/docs-GitHub%20Pages-10b981?style=flat-square)](https://907jyj-jung.github.io/binoracle/) [![Zero Deps](https://img.shields.io/badge/dependencies-0-22c55e?style=flat-square)](package.json) [![Node](https://img.shields.io/badge/node-%3E%3D20-339933?style=flat-square)](package.json) [![License: MIT](https://img.shields.io/badge/license-MIT-52525b?style=flat-square)](LICENSE)

**binoracle** is a zero-dependency **binary reverse engineering engine** and **CEGIS (Counterexample-Guided Inductive Synthesis) differential equivalence prover**.

Traditional decompilers emit unreadable pseudo-code; naive AI decompilers hallucinate subtle integer-overflow, signed-vs-unsigned, or control-flow bugs. `binoracle` parses raw WebAssembly 1.0 binaries from scratch, lifts stack bytecode symbolically, inspects PE/ELF headers & Shannon entropy, and **executes the original opaque `.wasm` binary natively in V8 against every decompiled candidate across 1,000+ adversarial fuzz vectors** — feeding exact counterexamples back into **Grok, Claude, GPT, or Gemini** until **100% bit-exact equivalence** is proven.

![BinOracle Reverse Engineering Workbench](docs/workbench-preview.png)

---

## Verified CEGIS Demo Output (`node dist/cli.js demo`)

```text
[fnv1a_mix] FNV-1a 32-bit Hash Round (57 bytes · WASM · Entropy 4.503 bits/byte)
  Symbolic Lift : PROVEN 1000/1000 bit-exact
  CEGIS Iter #1 : FAILED 514/1000 — Counterexample (2147483647, 0): WASM=2130706029 != JS=2130706032
                  Hint: Use Math.imul(a, b) for 32-bit integer multiplication wraparound
  CEGIS Iter #2 : PROVEN 1000/1000 bit-exact (CONVERGED)

[arx_cipher_round] ARX Symmetric Cipher Round (63 bytes · WASM)
  Symbolic Lift : PROVEN 1000/1000 bit-exact
  CEGIS Iter #1 : FAILED 516/1000 — Counterexample (0, -2147483648): WASM=-2147483584 != JS=2147483584
  CEGIS Iter #2 : PROVEN 1000/1000 bit-exact (CONVERGED)

[gcd_iter] Iterative Unsigned Euclidean GCD (73 bytes · WASM)
  Symbolic Lift : PROVEN 1000/1000 bit-exact
  CEGIS Iter #1 : FAILED 417/1000 — Counterexample (1, -1): WASM=1 != JS=-1
  CEGIS Iter #2 : PROVEN 1000/1000 bit-exact (CONVERGED)

[fee_clamp_bps] Branching Financial Basis-Points Fee Calculator (84 bytes · WASM)
  Symbolic Lift : PROVEN 1000/1000 bit-exact
  CEGIS Iter #1 : FAILED 636/1000 — Counterexample (1, -1): WASM=0 != JS=-1
  CEGIS Iter #2 : PROVEN 1000/1000 bit-exact (CONVERGED)
```

---

## Comparison vs. Traditional & Naive AI Decompilers

| Capability | Static Decompilers (Ghidra/wasm2c) | Naive LLM Decompilation | **`binoracle`** |
| :--- | :---: | :---: | :---: |
| Readable semantic code & algorithm naming | Low (raw locals/gotos) | High | **High (CEGIS-guided Grok/Claude/GPT/Gemini)** |
| **Bit-exact equivalence verification** | None | None (hallucinates bugs!) | **1,000-vector native V8 Differential Oracle** |
| **Automated counterexample repair loop** | None | Manual | **CEGIS loop feeds exact failing inputs back** |
| **PE / ELF / WASM Shannon entropy forensics** | Separate tools | None | **Built-in (flags packed sections > 7.0 bits/byte)** |
| **Zero runtime dependencies + MCP server** | Heavy native install | SaaS | **Pure TypeScript (`"dependencies": {}`) + MCP** |

---

## Quick Start (4 Real Compiled `.wasm` Challenges — Zero API Key)

```bash
git clone https://github.com/907jyj-jung/binoracle.git
cd binoracle
npm ci
npm run build

# 1. Run 4 opaque compiled WASM challenges (FNV-1a, ARX Cipher, Euclidean GCD, Fee Clamp)
#    Watches the Oracle catch buggy LLM decompilations and CEGIS repair them to 1,000/1,000 bit-exact!
node dist/cli.js demo

# 2. Launch the Interactive Reverse Engineering Workbench (http://127.0.0.1:4848)
node dist/cli.js ui

# 3. Inspect any PE (.exe/.dll), ELF, or WASM binary for section entropy & strings
node dist/cli.js inspect ./target.wasm

# 4. Run live CEGIS semantic decompilation with xAI Grok 4.7 (or Claude / GPT / Gemini)
XAI_API_KEY=xai-... node dist/cli.js cegis ./target.wasm --fn fnv1a_mix --provider grok

# 5. Register as an MCP server for grok-build, Claude Code, Codex, or Gemini CLI
grok mcp add binoracle -- node /path/to/binoracle/dist/cli.js mcp
```

---

## Architecture

![binoracle CEGIS Architecture](docs/architecture.svg)

```text
src/
  forensics.ts       PE32/PE32+, ELF32/ELF64, Mach-O, WASM parser + Shannon entropy + hex/strings
  wasm-decoder.ts    From-scratch LEB128 + WebAssembly 1.0 section parser & 55+ opcode disassembler
  wasm-lifter.ts     Symbolic stack-machine-to-JS/TS lifter + crypto/hash/loop algorithmic fingerprinter
  oracle.ts          1,000-vector V8 WebAssembly.Instance vs isolated node:vm differential fuzzing oracle
  cegis.ts           Counterexample-Guided Inductive Synthesis loop for Grok, Claude, GPT & Gemini
  demo-binaries.ts   From-scratch WASM 1.0 binary assembler + 4 real compiled reverse-engineering traps
  workbench-ui.ts    Dark-mode interactive Hex / Disassembly / Live Oracle / CEGIS Workbench (port 4848)
  mcp-server.ts      Native stdio MCP server (inspect_binary, disassemble_and_lift_wasm, prove_equivalence)
```

---

## FAQ & When to Use

- **When should I use `binoracle`?**  
  Use `binoracle` whenever you need to reverse-engineer opaque WebAssembly modules, triage packed PE/ELF binaries by Shannon entropy, or guarantee that an AI-refactored/decompiled function matches the original compiled binary bit-for-bit across `INT32` boundary and overflow cases.
- **Why do naive LLM decompilers fail on WebAssembly?**  
  JavaScript numbers are IEEE-754 float64, whereas WebAssembly `i32` uses 32-bit two's-complement wraparound (`Math.imul`, `| 0`, `>>> 0`, `i32.rem_u`). Naive LLM decompilations routinely drop `Math.imul` or confuse `>>` with `>>>` — passing toy inputs like `fn(2, 3)` while silently corrupting real hashes and ciphers. `binoracle` catches these counterexamples in milliseconds.

## License

MIT
