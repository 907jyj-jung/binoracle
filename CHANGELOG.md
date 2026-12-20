# Changelog

All notable changes to `binoracle` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.3.0] - 2026-12-20

### Added
- **Live Client-Side Browser WASM Workbench:** Deployed an interactive, 100% client-side WebAssembly reverse-engineering and differential verification workbench at [`https://907jyj-jung.github.io/binoracle/`](https://907jyj-jung.github.io/binoracle/) (zero install, zero server upload, native browser `WebAssembly.Instance`, live SVG CFG, drag-and-drop `.wasm`).
- **Multi-Section WASM Support:** Extended the from-scratch decoder and lifter with module **globals** (`global.get`/`global.set` + initializers), active **`.rodata` data segments**, **`0xfc` prefix instructions** (saturating truncations & bulk-memory ops), and **`br_table`** jump tables (~150+ decoded / ~85+ lifted opcodes).
- **Lifter Temp-Materialization Aliasing Rules:** Materializes aliased symbolic stack operands into immutable temporaries (`const t_N = ...`) prior to mutating `local.set`, `local.tee`, `global.set`, or memory store instructions to preserve exact WebAssembly evaluation order.
- **Trap-Equivalence Checking:** Oracle now explicitly verifies whether WASM and candidate JS trap identically (division by zero, `INT_MIN / -1`, `unreachable`, OOB memory) rather than silently skipping asymmetric traps.
- **Engineering & Security Documentation:** Added [`ARCHITECTURE.md`](ARCHITECTURE.md), [`THREAT_MODEL.md`](THREAT_MODEL.md), and `CHANGELOG.md`.

### Security
- **Hardened Candidate Execution Context:** Configured `node:vm` context creation with `codeGeneration: { strings: false, wasm: false }` and `microtaskMode: "afterEvaluate"`, disabled `Promise`/`queueMicrotask` in the VM prelude, replaced mutable `globalThis.__bo_*` IPC with unforgeable lexical closure length-prefixed primitive framing, and stopped oracle vector loops immediately on timeout (preventing DoS amplification).
- **Identifier Sanitization & XSS Hardening:** Added strict `sanitizeJsIdent`/`isSafeJsIdent` checks for emitted export/callee names in `src/wasm-lifter.ts` and oracles, escaped quotes/backslashes/newlines in `escSvg()` and `renderCfgDot()`, and added CSP/`X-Content-Type-Options: nosniff`/`X-Frame-Options: DENY` headers plus proper HTTP `400`/`413` responses on Workbench `POST` endpoints.
- **Workbench CSRF Origin Lock:** Enforced strict `Origin` / `Host` verification on local HTTP Workbench `POST` endpoints (`/api/upload`, `/api/prove`, `/api/cegis-demo`).
- **Round 2 Soundness & Performance Fixes:** Fixed `binary-diff.ts` to compare module globals and `.rodata` data segments (and transitive global/memory effects), capped WASM `locals` declarations (`MAX_TOTAL_LOCALS = 50,000`) to prevent OOM DoS, moved critical boundary extreme pairs (`INT32_MIN/-1`, `NaN`, `±Infinity`, `2^53±1`) into 2+-param vector matrices, fixed transitive `usesMemory` / trapping `drop` / call-before-`global.set` / OOB `memory.fill` & `memory.copy` / `i32.trunc_f64_s` / `-0` lifting, rejected directory paths in MCP, and batched `node:vm` execution (~11.9× faster test suite: 21/21 passing in ~6.2s).

### Changed
- **Accurate Verification Terminology:** Updated documentation to describe `binoracle` honestly as a **Differential Equivalence Verification** engine (explicitly distinguishing 1,000-vector differential testing from SMT formal proofs) and clearly labeled `binoracle demo` CEGIS as an offline simulated replay vs. live `binoracle cegis --provider grok`.

---

## [0.2.0] - 2026-12-20

### Added
- **64-bit `i64` BigInt, `f32`/`f64` & Linear Memory Support:** Extended the WASM decoder, symbolic lifter, and V8 differential oracle to verify 64-bit `BigInt` wraparound (`SplitMix64`) and in-place linear-memory byte mutations (`XOR` stream cipher).
- **Basic-Block Control-Flow Graph (`src/cfg.ts`):** Added CFG extraction, McCabe cyclomatic complexity calculation, and zero-dependency JSON, Mermaid, DOT, and dark-mode SVG renderers (`binoracle cfg`).
- **BinDiff Structural + Semantic Differ (`src/binary-diff.ts`):** Added opcode-bigram Jaccard similarity paired with V8 semantic differential comparison (`binoracle diff`).
- **QuickCheck-Style Counterexample Shrinker:** Added unit-probe and binary-search delta minimization toward minimal failing inputs in `src/oracle.ts`.
- **Drag-and-Drop Local Workbench & 5-Tool MCP Server:** Added `.wasm` upload support to `binoracle ui` and expanded `binoracle mcp` to 5 tools (`inspect_binary`, `disassemble_and_lift_wasm`, `prove_equivalence`, `build_wasm_cfg`, `diff_wasm_binaries`).

---

## [0.1.0] - 2026-12-20

### Added
- Initial release of `binoracle` — zero-dependency binary reverse-engineering and CEGIS differential verification engine.
- From-scratch WebAssembly 1.0 LEB128 decoder and `i32` symbolic stack-to-JS lifter with algorithmic fingerprinting.
- Multi-format binary forensics (`PE32`, `PE32+`, `ELF32`, `ELF64`, `Mach-O`, `WASM`) with per-section Shannon entropy analysis, ASCII strings, and hex dumps.
- 1,000-vector V8 differential equivalence oracle and 4-provider CEGIS synthesis loop (`grok`, `claude`, `openai`, `gemini`).
